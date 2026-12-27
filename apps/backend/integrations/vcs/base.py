# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What every code host adapter shares (DevSecOps stage 4, unit 4-07).

An adapter speaks one host's REST API with one credential. It does four
things: post a commit status, list a commit's statuses with their authors,
create or update the portal's note on a change request, and read the merge
settings that decide whether a failing status blocks a merge. It also reads
the account a token belongs to, which a connection records when the token is
stored.

Outbound safety lives here so both hosts get the same:

- Every request goes to the credential's API base and nowhere else. The URL
  is built from that base, and :meth:`VcsAdapter._send` refuses a URL whose
  scheme, host or port differ, or which is not under the base path.
- Redirects are never followed (``follow_redirects=False`` on each request,
  whatever client was injected). A 3xx is an unexpected status.
- Every request has a timeout.
- The token is a header value only. It is not part of a URL, not in a log
  line, not in an exception message, and not in :class:`VcsCredential`'s
  ``repr``. Response bodies are never echoed into errors.

On a connection path (any credential but the deployment default, which keeps
the PR comment's behaviour byte for byte):

- The client the adapter opens dials one screened address for its whole life,
  unless the environment proxy applies to the host, in which case it goes
  through the proxy unpinned (:mod:`integrations.vcs.pinning`).
- A transport error is reported by its class name only, never ``str(exc)``.
- A change note is ours only when its author is the token's account
  (``token_user_id``); a planted note carrying the marker is left alone.

Host-specific behaviour (auth header, update verb, the GitLab same-state
answer) lives in the subclasses.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
import structlog

from core.product_identity import user_agent
from core.url_guard import CodeHostValidationError, screen_code_host, screen_code_host_name
from integrations.vcs.pinning import environment_proxy_for, pinned_client, proxied_client

log = structlog.get_logger("integrations.vcs")

#: The default per-request timeout. Every host call is a small JSON request;
#: the PR comment path used 10 seconds and the status path keeps it.
HTTP_TIMEOUT_SECONDS = 10.0

#: The portal's own vocabulary for a status. GitHub has no ``running`` or
#: ``canceled``; its adapter maps them (``running`` to ``pending``,
#: ``canceled`` to ``error``).
CommitState = Literal["pending", "running", "success", "failed", "canceled"]
COMMIT_STATES: tuple[str, ...] = ("pending", "running", "success", "failed", "canceled")

#: D4-9 as measured in 4-00: GitLab accepts any name length, so the portal
#: sets the limit. ASCII only, so a name never renders oddly in a host's UI.
STATUS_NAME_RE = re.compile(r"\A[A-Za-z0-9._/+-]{1,255}\Z")

#: Longest status description, in characters, each host accepts: GitLab
#: rejects over 255 (4-00 f), GitHub over 140.
DESCRIPTION_MAX = 255
GITHUB_DESCRIPTION_MAX = 140
DESCRIPTION_LIMITS: dict[str, int] = {
    "gitlab": DESCRIPTION_MAX,
    "github": GITHUB_DESCRIPTION_MAX,
}

#: A full commit id, SHA-1 or SHA-256, lower-case.
SHA_RE = re.compile(r"\A([0-9a-f]{40}|[0-9a-f]{64})\Z")


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class VcsError(Exception):
    """Base class. ``status_code`` is what an API route answers with.

    ``response_code`` is the host's HTTP status when one was received, None
    when the host was not reached or the adapter refused before a request.
    """

    status_code: int = 502
    title: str = "Code Host Error"

    def __init__(self, *args: object, response_code: int | None = None) -> None:
        super().__init__(*args)
        self.response_code = response_code


class VcsBadGateway(VcsError):
    """The host answered 5xx or an unexpected status, or was not reached."""

    title = "Bad Gateway (Code Host)"


class VcsUnauthorized(VcsError):
    """The host rejected the token."""

    title = "Code Host Authentication Failed"


class VcsNotFound(VcsError):
    """The host answered 404 for a resource the call named."""

    title = "Code Host Resource Not Found"


class VcsHostNotAllowed(VcsError):
    """A request would have left the credential's API host. A bug, not input."""

    title = "Code Host Not Allowed"


class VcsRefused(VcsError):
    """The host received the request and refused it (a 4xx other than an
    authentication failure or 404), for example a GitLab status transition
    to a state other than the current one."""

    status_code = 502
    title = "Code Host Refused The Request"


class VcsInputError(VcsError):
    """The caller passed something the adapter refuses before any request."""

    status_code = 422
    title = "Invalid Code Host Request"


# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------


CredentialSource = Literal["connection", "deployment_default", "app_installation"]


@dataclass(frozen=True)
class VcsCredential:
    """One token for one API base. ``token`` stays out of ``repr``."""

    host_kind: Literal["github", "gitlab"]
    api_base_url: str
    token: str = field(repr=False)
    source: CredentialSource = "connection"
    connection_id: uuid.UUID | None = None
    #: The account the token posts as, when known (a stored connection).
    token_user_id: str | None = None
    #: The address the host name was screened to, when the caller already
    #: resolved it. The adapter dials it instead of resolving again.
    pinned_address: str | None = None

    @property
    def is_deployment_default(self) -> bool:
        """The PR comment's environment token, whose behaviour is frozen."""
        return self.source == "deployment_default"


@dataclass(frozen=True)
class StatusAuthor:
    id: str | None
    username: str | None


@dataclass(frozen=True)
class CommitStatus:
    """One status as the host reports it, in the portal's state vocabulary."""

    id: str | None
    name: str
    state: str
    description: str | None
    target_url: str | None
    author: StatusAuthor
    #: The state word the host used, before mapping to :data:`COMMIT_STATES`.
    host_state: str | None = None
    pipeline_id: int | None = None
    created_at: str | None = None


@dataclass(frozen=True)
class PostedStatus:
    """The outcome of :meth:`VcsAdapter.post_commit_status`.

    ``unchanged`` is true when the host refused the post because the status
    already had that state (GitLab's same-state 400); the status on the host
    is what the caller asked for, so this counts as success.
    """

    status: CommitStatus | None
    unchanged: bool = False


@dataclass(frozen=True)
class NoteResult:
    status: Literal["posted", "updated"]
    note_id: int | None
    url: str | None


@dataclass(frozen=True)
class MergeSettings:
    """What decides whether a failing status blocks a merge.

    ``None`` means the host did not say (or the token may not read it); a
    caller shows that as unknown, never as safe.
    """

    default_branch: str | None
    #: GitLab: ``only_allow_merge_if_pipeline_succeeds``. GitHub: the default
    #: branch has required status checks.
    requires_passing_checks: bool | None
    #: GitHub only: the required check names. GitLab has no such list (4-00 b).
    required_check_names: tuple[str, ...] | None = None
    #: GitLab only.
    allows_skipped_pipeline: bool | None = None
    merge_results_pipelines: bool | None = None
    merge_trains: bool | None = None


@dataclass(frozen=True)
class TokenUser:
    id: str
    username: str | None


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------


def validate_status_name(name: str) -> str:
    if not isinstance(name, str) or not STATUS_NAME_RE.match(name):
        raise VcsInputError("status name must be 1 to 255 ASCII letters, digits or . _ / + -")
    return name


def validate_sha(sha: str) -> str:
    if not isinstance(sha, str) or not SHA_RE.match(sha):
        raise VcsInputError("sha must be a full lower-case commit id")
    return sha


def validate_target_url(target_url: str | None) -> str | None:
    if target_url is None:
        return None
    parts = urlsplit(target_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise VcsInputError("target_url must be an http or https URL")
    return target_url


def description_limit(host_kind: str | None) -> int:
    """The description limit of a host; the smallest one when unknown."""
    return DESCRIPTION_LIMITS.get(host_kind or "", GITHUB_DESCRIPTION_MAX)


def clip_description(description: str | None, limit: int = DESCRIPTION_MAX) -> str | None:
    """``description`` cut to ``limit`` characters, ending in ``...``."""
    if description is None or len(description) <= limit:
        return description
    return description[: limit - 3] + "..."


def validate_state(state: str) -> str:
    if state not in COMMIT_STATES:
        raise VcsInputError(f"state must be one of {list(COMMIT_STATES)}")
    return state


class VcsAdapter:
    """Shared request plumbing. Subclasses implement the four operations."""

    host_kind: str = ""
    #: The refs this host keeps a change request's code under, its number as
    #: the one group. The code is the author's, who may be working in a fork.
    change_request_ref: re.Pattern[str] = re.compile(r"(?!)")

    @classmethod
    def change_request_number(cls, ref: str) -> int | None:
        """The change request ``ref`` belongs to, or ``None`` for any other ref."""
        match = cls.change_request_ref.fullmatch(ref)
        return int(match.group(1)) if match else None

    @staticmethod
    def confirmed_change_request(payload: dict[str, Any]) -> int | None:
        """The change request of a webhook delivery, if it is the repository's own.

        ``None`` when the source is a fork, and just as much when the delivery
        does not say, or is not about a change request.
        """
        raise NotImplementedError

    def __init__(
        self,
        credential: VcsCredential,
        *,
        http_client: httpx.AsyncClient | None = None,
        agent: str = "vcs-connection",
        timeout: float = HTTP_TIMEOUT_SECONDS,
    ) -> None:
        if credential.host_kind != self.host_kind:
            raise VcsInputError("credential is for a different host kind")
        self._credential = credential
        self._client = http_client
        self._owns_client = False
        self._agent = user_agent(agent)
        self._timeout = timeout
        base = urlsplit(credential.api_base_url)
        if base.scheme not in ("http", "https") or not base.hostname:
            raise VcsInputError("api_base_url must be an http or https URL")
        self._base = credential.api_base_url.rstrip("/")
        self._scheme = base.scheme
        self._netloc = (base.hostname or "").lower(), base.port

    @property
    def credential(self) -> VcsCredential:
        return self._credential

    # -- plumbing ---------------------------------------------------------

    def _headers(self) -> dict[str, str]:  # pragma: no cover - subclasses
        raise NotImplementedError

    def _check_url(self, url: str) -> None:
        """Refuse any URL that is not under the credential's API base."""
        parts = urlsplit(url)
        same_origin = (
            parts.scheme == self._scheme
            and ((parts.hostname or "").lower(), parts.port) == self._netloc
            and not parts.username
            and not parts.password
        )
        if not same_origin or not (url == self._base or url.startswith(self._base + "/")):
            # The URL is built from the base, so this is a bug. The message
            # names neither URL: either could carry a path an operator typed.
            raise VcsHostNotAllowed("refused a request outside the connection's API host")

    async def _send(
        self,
        method: str,
        url: str,
        *,
        json: Any = None,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """One request, after the host check. Transport errors propagate."""
        self._check_url(url)
        if self._client is None:
            self._client = await self._open_client()
            self._owns_client = True
        return await self._client.request(
            method,
            url,
            headers=self._headers(),
            json=json,
            params=params,
            follow_redirects=False,
        )

    async def _open_client(self) -> httpx.AsyncClient:
        """The client this adapter owns.

        The deployment default keeps the plain client the PR comment always
        used. A connection whose host the environment proxy applies to goes
        through that proxy, unpinned: the proxy resolves the name and owns
        egress policy, and the backend checks only what needs no DNS. Any
        other connection resolves its host once, screens every address, and
        dials the first one for the rest of the adapter's life. An injected
        client is used as given.
        """
        if self._credential.is_deployment_default:
            return httpx.AsyncClient(timeout=self._timeout)
        host = self._netloc[0]
        proxy = environment_proxy_for(self._base)
        if proxy is not None:
            try:
                screen_code_host_name(host)
            except CodeHostValidationError as exc:
                raise VcsHostNotAllowed(
                    f"{self.host_kind} host is not allowed: {type(exc).__name__}"
                ) from exc
            return proxied_client(proxy=proxy, timeout=self._timeout)
        try:
            # getaddrinfo blocks; off the event loop. A pinned address the
            # caller passed is an IP literal and is screened without DNS.
            address = await asyncio.to_thread(
                screen_code_host, self._credential.pinned_address or host
            )
        except CodeHostValidationError as exc:
            raise VcsHostNotAllowed(
                f"{self.host_kind} host address is not allowed: {type(exc).__name__}"
            ) from exc
        return pinned_client(host=host, address=address, timeout=self._timeout)

    def _transport_reason(self, exc: Exception) -> str:
        """What a transport error says: the legacy text, or only its class name."""
        if self._credential.is_deployment_default:
            return str(exc)
        return type(exc).__name__

    def _owns_note(self, author: Any) -> bool:
        """Whether a note carrying the marker was written by this token.

        The deployment default keeps the PR comment's rule (the marker alone).
        On a connection path the note's author must be the account the token
        posts as; with that account unknown, no note is ours and a new one is
        created rather than overwriting one somebody else planted.
        """
        if self._credential.is_deployment_default:
            return True
        expected = self._credential.token_user_id
        if not expected or not isinstance(author, dict):
            return False
        actual = author.get("id")
        return actual is not None and str(actual) == expected

    async def aclose(self) -> None:
        """Close the client this adapter opened itself; an injected one stays open."""
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None
            self._owns_client = False

    async def __aenter__(self) -> VcsAdapter:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def _json(
        self,
        method: str,
        url: str,
        *,
        what: str,
        ok: tuple[int, ...] = (200,),
        json: Any = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        """Send, map the status, and parse JSON. Bodies are never echoed."""
        try:
            response = await self._send(method, url, json=json, params=params)
        except httpx.HTTPError as exc:
            raise VcsBadGateway(f"{self.host_kind} {what} failed: {type(exc).__name__}") from exc
        code = response.status_code
        if code in (401, 403):
            raise VcsUnauthorized(
                f"{self.host_kind} rejected the token for {what}: {code}", response_code=code
            )
        if code == 404:
            raise VcsNotFound(f"{self.host_kind} returned 404 for {what}", response_code=code)
        if code >= 500:
            raise VcsBadGateway(f"{self.host_kind} returned {code} for {what}", response_code=code)
        if code not in ok:
            raise VcsBadGateway(
                f"{self.host_kind} returned unexpected {code} for {what}", response_code=code
            )
        try:
            return response.json()
        except ValueError as exc:
            raise VcsBadGateway(f"{self.host_kind} {what} response was not JSON") from exc

    # -- operations -------------------------------------------------------

    async def get_token_user(self) -> TokenUser:  # pragma: no cover - subclasses
        raise NotImplementedError

    async def post_commit_status(
        self,
        *,
        repo_full_name: str,
        sha: str,
        state: str,
        name: str,
        description: str | None = None,
        target_url: str | None = None,
        pipeline_id: int | None = None,
    ) -> PostedStatus:  # pragma: no cover - subclasses
        raise NotImplementedError

    async def list_commit_statuses(
        self,
        *,
        repo_full_name: str,
        sha: str,
        pipeline_id: int | None = None,
    ) -> list[CommitStatus]:  # pragma: no cover - subclasses
        raise NotImplementedError

    async def upsert_change_note(
        self,
        *,
        repo_full_name: str,
        number: int,
        body: str,
        marker: str,
    ) -> NoteResult:  # pragma: no cover - subclasses
        raise NotImplementedError

    async def get_merge_settings(
        self, *, repo_full_name: str
    ) -> MergeSettings:  # pragma: no cover - subclasses
        raise NotImplementedError


def same_id(left: Any, right: Any) -> bool:
    """Whether two ids from a delivery are both there and equal.

    Two missing ones are not: ``None == None`` would confirm a fork whose
    delivery lost both.
    """
    return type(left) is int and type(right) is int and left > 0 and left == right


def author_from(payload: Any, *, id_key: str = "id", name_key: str) -> StatusAuthor:
    if not isinstance(payload, dict):
        return StatusAuthor(id=None, username=None)
    raw_id = payload.get(id_key)
    raw_name = payload.get(name_key)
    return StatusAuthor(
        id=str(raw_id) if raw_id is not None else None,
        username=str(raw_name) if raw_name is not None else None,
    )


__all__ = [
    "COMMIT_STATES",
    "DESCRIPTION_LIMITS",
    "DESCRIPTION_MAX",
    "GITHUB_DESCRIPTION_MAX",
    "HTTP_TIMEOUT_SECONDS",
    "STATUS_NAME_RE",
    "CommitState",
    "CommitStatus",
    "CredentialSource",
    "MergeSettings",
    "NoteResult",
    "PostedStatus",
    "StatusAuthor",
    "TokenUser",
    "VcsAdapter",
    "VcsBadGateway",
    "VcsCredential",
    "VcsError",
    "VcsHostNotAllowed",
    "VcsInputError",
    "VcsNotFound",
    "VcsRefused",
    "VcsUnauthorized",
    "author_from",
    "clip_description",
    "description_limit",
    "validate_sha",
    "validate_state",
    "validate_status_name",
    "validate_target_url",
]
