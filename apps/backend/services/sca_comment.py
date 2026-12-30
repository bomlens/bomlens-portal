# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
SCA PR-comment service — Phase 5 PR #17.

Composes the Markdown body the portal posts to GitHub PRs and (optionally)
calls the GitHub API to create-or-update the comment.

Design choices
--------------
* **Stub-first**. PR #17 ships the comment *builder* and an HTTP client
  wrapper, but the default code path is ``dry_run`` — we render the Markdown
  and return it without touching api.github.com. Production wiring (App
  installation tokens, rate-limit handling, retries) lands in PR #18 alongside
  the GitHub Actions integration. Dry-run keeps the PR scope tight while
  still giving CI a concrete contract to integrate against.

* **Marker-based update**. Every comment we post starts with the HTML
  comment ``<!-- trustedoss-sca-bot -->``. When the same scan is re-evaluated
  (e.g. a force-push to the PR branch) the service finds the existing
  comment by this marker and PATCHes it instead of posting a new one. That
  avoids the "PR turns into a wall of bot noise" anti-pattern that early SCA
  tools shipped with.

* **Token never logged**. The GitHub token arrives via a function argument,
  is forwarded to ``Authorization: Bearer ...``, and never enters the
  structlog payload. The endpoint that calls into us reads the token from
  ``os.getenv()`` at request time (CLAUDE.md core rule #11) — module-level
  caching of secrets is forbidden.

* **No silent failures**. When the live HTTP path is exercised
  (``dry_run=False``) and the GitHub API returns a non-2xx, the function
  raises :class:`SCACommentError` with a problem-mappable status code. We do
  NOT swallow errors and return ``status='posted'`` with a null id — the CI
  runner needs to know whether the comment landed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

import httpx
import structlog

from core.product_identity import PRODUCT_NAME, user_agent
from integrations.vcs import VcsCredential, VcsError, VcsUnauthorized, adapter_for
from integrations.vcs.github import github_headers
from integrations.vcs.gitlab import gitlab_headers
from services.gate_checks import Violation
from services.gate_verdict_service import repository_key
from services.host_text import clean, violation_lines, words
from services.policy_gate import GateResult
from services.source_match_gate import UnconfirmedMatch

_USER_AGENT = user_agent("sca-comment")

log = structlog.get_logger("sca_comment.service")

#: Constant, not configurable. GitHub Enterprise Server is self-hosted and
#: would need this to be a setting, and the rest of the GitHub path assumes
#: github.com in ways this constant alone does not fix. Opening it belongs with
#: that work; this is the place to start looking when somebody does.
GITHUB_API_BASE = "https://api.github.com"


def gitlab_api_base() -> str:
    """Where the GitLab API lives, read at call time (CLAUDE.md rule 11).

    Configurable where GitHub's is not, and the asymmetry is the point: a
    self-hosted GitLab is the ordinary case rather than the exception, and a
    client that only spoke to gitlab.com would be no use to the deployments
    this exists for.

    A private certificate authority on that instance is the next thing that
    stops this call, and it is configured the same way every other outbound
    call is: see the admin guide's private-CA page.
    """
    import os

    return (os.getenv("GITLAB_API_BASE") or "https://gitlab.com/api/v4").rstrip("/")


def gitlab_host_aliases() -> frozenset[str]:
    """Other host names of the GitLab at ``GITLAB_API_BASE``, read at call time.

    For an installation whose projects clone from another name than the one the
    portal calls. Host names alone, separated by commas; empty by default. An
    entry with a scheme, a port or a path can match nothing and is left out
    with a warning, which gives its position only: the entry may hold a
    password. Ports are not compared, so two GitLab servers on one host are not
    told apart.
    """
    import os

    names: set[str] = set()
    ignored: list[int] = []
    for position, entry in enumerate((os.getenv("GITLAB_HOST_ALIASES") or "").split(","), 1):
        name = entry.strip().lower().removesuffix(".")
        # One colon is a port; an IPv6 address has more.
        if "/" in name or "@" in name or name.count(":") == 1:
            ignored.append(position)
        elif name:
            names.add(name)
    if ignored:
        log.warning(
            "gitlab_host_aliases_ignored",
            env_var="GITLAB_HOST_ALIASES",
            ignored_positions=ignored,
            hint="host names only: no scheme, port or path",
        )
    return frozenset(names)


#: ``git@host:/path``: the leading slash is one git accepts.
_SCP_ABSOLUTE = re.compile(r"^([^/\s:]+:)/(?!/)")
#: The ``.git`` at the end in any letter case, which ``repository_key`` drops
#: in lower case.
_GIT_SUFFIX = re.compile(r"\.git(?=/*$)", re.IGNORECASE)
#: github.com, the name that redirects to it, and its SSH address on port 443.
_GITHUB_HOSTS = frozenset({"github.com", "www.github.com", "ssh.github.com"})


# The marker is a literal HTML comment so it never renders, and it is unique
# enough that a search for it across other bots' comments returns no false
# positives. Do NOT change this string in a backwards-incompatible way: we
# rely on it to find the existing comment we previously posted.
COMMENT_MARKER = "<!-- trustedoss-sca-bot -->"

# Cap a single HTTP call at 10s. GitHub's PR-comment endpoint is consistently
# < 1s, so a 10x headroom is enough for transient blips without letting a
# slow upstream hold a worker hostage.
_HTTP_TIMEOUT_SECONDS = 10.0


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class SCACommentError(Exception):
    """Base class for SCA-comment errors. Each carries an HTTP status."""

    status_code: int = 502
    title: str = "PR Comment Error"


class SCACommentBadGateway(SCACommentError):
    """GitHub returned 5xx or the request never reached it."""

    status_code = 502
    title = "Bad Gateway (GitHub)"


class SCACommentUnauthorized(SCACommentError):
    """GitHub rejected the bearer token (401/403)."""

    status_code = 502  # surfaced as upstream-auth failure to the caller
    title = "GitHub Authentication Failed"


class SCACommentRepositoryMismatch(SCACommentError):
    """The named repository is not the project's own."""

    status_code = 422
    title = "Repository Mismatch"


def _repository_mismatch(git_url: str | None, provider: str, repo_full_name: str) -> str | None:
    """Why ``repo_full_name`` is not the project's repository, or None."""
    try:
        url = _SCP_ABSOLUTE.sub(r"\1", (git_url or "").strip())
        own = repository_key(_GIT_SUFFIX.sub(".git", url))
    except ValueError:
        own = None
    if own is None:
        return "this project has no usable git_url; set it in the project settings to post comments"
    own_host, _, own_path = own.partition("/")
    # A host name may end in the dot of the DNS root.
    own_host = own_host.removesuffix(".")
    path = repo_full_name.lower()
    if provider == "gitlab":
        api = urlsplit(gitlab_api_base())
        if own_host not in {
            (api.hostname or "").lower().removesuffix("."),
            *gitlab_host_aliases(),
        }:
            return (
                "the host of this project's git_url is not the one in GITLAB_API_BASE; "
                "correct the git_url in the project settings, or add the host to "
                "GITLAB_HOST_ALIASES if it is the same GitLab"
            )
        prefix = api.path.removesuffix("/api/v4").strip("/").lower()
        if prefix and (git_url or "").strip().lower().startswith(("http://", "https://")):
            path = f"{prefix}/{path}"
    elif own_host not in _GITHUB_HOSTS:
        return "this project's git_url is not on github.com; correct it in the project settings"
    if own_path != path:
        return (
            "repo_full_name is not the repository of this project's git_url; correct the "
            "git_url in the project settings if the repository was renamed or moved"
        )
    return None


def assert_comment_repository(git_url: str | None, *, provider: str, repo_full_name: str) -> None:
    """Raise unless ``repo_full_name`` on ``provider`` is the repository of the
    project's ``git_url``: the same host and the same path, letter case aside.

    An http(s) ``git_url`` carries the path a GitLab is served under
    (``https://host/gitlab/group/app.git``); an SSH one does not. A project
    without a usable ``git_url`` has no repository to comment on. A GitLab
    known by other host names lists them in ``GITLAB_HOST_ALIASES``; the path
    has to match all the same.
    """
    reason = _repository_mismatch(git_url, provider, repo_full_name)
    if reason is not None:
        raise SCACommentRepositoryMismatch(reason)


# ---------------------------------------------------------------------------
# Markdown builder
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RecommendedUpgrade:
    """One "bump this dependency" row the comment surfaces (v2.2 2.2-a3).

    Built by the router from the scan's open findings + the upgrade
    recommendation engine. The service stays pure (no DB access). ``cve_ids``
    is a short list of the CVEs the upgrade resolves for the component (capped
    by the router so the comment never explodes).
    """

    component_name: str
    current_version: str
    recommended_version: str
    max_severity: str
    direct: bool
    cve_ids: tuple[str, ...]


@dataclass(frozen=True)
class CommitStatusNote:
    """The gate verdict of the scanned commit (stage 4, unit 4-19). Its text
    is built by the portal from gate names, counts and status codes."""

    #: ``gate_verdicts.target_state``: success, failure, pending or error.
    target_state: str
    description: str
    #: ``gate_verdicts.delivery_state``.
    delivery_state: str
    verdict_url: str | None = None
    #: The most severe findings against the failing gates, read when the
    #: comment is written, and how many more there are.
    violations: tuple[Violation, ...] = ()
    remaining: int = 0
    exception_url: str | None = None
    exception_check: str | None = None


def _commit_status_lines(note: CommitStatusNote, language: str) -> list[str]:
    """The verdict line first (words, not colour or glyphs), then the worst
    findings and the two next actions."""
    t = words(language)
    word = t.get(f"status_{note.target_state}", "UNKNOWN")
    unposted = "" if note.delivery_state == "posted" else t["unconfirmed"]
    lines = [f"**{t['commit_status']}**: **{word}**{unposted}. {note.description}".rstrip()]
    listed = violation_lines(note.violations, note.remaining, language, code_spans=True)
    if listed:
        lines.extend(["", *listed, ""])
    if note.verdict_url:
        lines.append(f"[{t['details']}]({note.verdict_url})")
    if note.exception_url:
        label = t["exception"].format(check=note.exception_check)
        # A second line of its own, so the two links do not run together.
        if note.verdict_url:
            lines[-1] += "  "
        lines.append(f"[{label}]({note.exception_url})")
    lines.append("")
    return lines


@dataclass(frozen=True)
class CommentSummary:
    """Numbers the Markdown body needs beyond the gate result.

    Built by the router from the project's latest scan so the service stays
    pure (no DB access here).
    """

    components_count: int
    severity_distribution: dict[str, int]
    license_distribution: dict[str, int]
    project_url: str | None = None
    # v2.2 2.2-a3 — the highest-priority "upgrade to X" recommendations for this
    # scan, already sorted (most urgent first) and capped by the router. Empty
    # when no actionable upgrade was found; the comment then omits the section.
    recommended_upgrades: tuple[RecommendedUpgrade, ...] = ()
    #: Set only while gate verdicts are on and the commit has one.
    commit_status: CommitStatusNote | None = None
    #: Findings the gate does not count because of an approved exception, left
    #: out of ``severity_distribution``. Only the number is shown: who approved an
    #: exception and why is not for everyone who can read the pull request.
    released_count: int = 0
    #: ``HOST_TEXT_LANGUAGE``: ``en`` or ``ko``. The gate reason and the
    #: finding values stay as they are.
    language: str = "en"


def _format_severity_line(label: str, glyph: str, count: int) -> str:
    """Render one severity bullet. Lower-case label, count right-aligned."""
    return f"- {glyph} **{label}**: {count}"


def _gate_badge(gate: str) -> str:
    """ASCII badge for the gate verdict — no emoji to keep output portable."""
    if gate == "fail":
        return "FAIL"
    return "PASS"


def _reachable_mode_advisory(gate_result: GateResult, language: str = "en") -> str | None:
    """Advisory line surfacing the reachable-only critical mode (display only).

    Security-reviewer fix-first (Medium #2): when the opt-in
    ``GATE_REACHABLE_CRITICAL_ONLY`` mode is enabled, a reviewer reading the PR
    comment must be able to SEE that the critical verdict may have been narrowed
    to reachable findings — otherwise the relaxation is invisible. This NEVER
    changes the verdict; it only annotates it.

    Two truthful states:
      * The mode was enabled AND actually took effect (the scan was
        reachability-analysed): tell the reviewer that criticals not proven
        reachable were not counted, and how many reachable criticals remain.
      * The mode was enabled but had NO effect (safe-by-default fallback: the
        scan has no reachability analysis — e.g. a non-Go ecosystem): say so
        explicitly, so nobody assumes a relaxed gate when the gate actually ran
        at full strength.

    Returns None when the mode is off (``reachable_gate_enforced`` False), so the
    legacy comment body is byte-for-byte unchanged.
    """
    if not gate_result.reachable_gate_enforced:
        return None
    if language == "ko":
        if gate_result.reachable_relaxation_applied:
            return (
                "> 도달 가능한 치명 취약점만 막는 모드입니다. 도달 가능한 치명 "
                f"{gate_result.reachable_critical_cve_count}건이며, 도달이 확인되지 않은 "
                "치명 취약점은 게이트에 넣지 않았습니다."
            )
        return (
            "> 도달 가능한 치명 취약점만 막는 모드를 요청했지만 이 스캔에는 도달 가능성 "
            "분석이 없어 미해결 치명 취약점을 모두 평가했습니다."
        )
    if gate_result.reachable_relaxation_applied:
        n = gate_result.reachable_critical_cve_count
        noun = "critical" if n == 1 else "criticals"
        return (
            f"> Reachable-only critical mode active — {n} reachable {noun}; "
            "criticals not proven reachable were not counted toward the gate."
        )
    return (
        "> Reachable-only critical mode requested, but this scan has no "
        "reachability analysis — the gate evaluated all open criticals."
    )


#: What the comment says when the evaluated scan produced no components. The
#: keys are ``services.scan_outcome``'s two empty outcomes; a contract test
#: holds them to that vocabulary.
COMPONENT_OUTCOME_ADVISORIES: dict[str, str] = {
    "empty_with_manifests": (
        "> **Warning: no components found.** The source declares dependencies "
        "(dependency manifests are present), but this scan produced no "
        "components, so every count below is 0 for that reason and a pass "
        "here is not a clean result. Check the scan log before relying on "
        "this verdict."
    ),
    "empty_no_manifests": (
        "> **Note: no components found.** The source has no dependency "
        "manifest BomLens Portal reads, so nothing was scanned. Check that "
        "BomLens Portal supports this build system before treating the verdict as a pass."
    ),
}


_COMPONENT_OUTCOME_ADVISORIES_KO: dict[str, str] = {
    "empty_with_manifests": (
        "> **경고: 컴포넌트를 찾지 못했습니다.** 소스에 의존성 파일이 있는데 이 스캔은 "
        "컴포넌트를 만들지 않았습니다. 그래서 아래 건수가 모두 0이며, 통과라고 해도 "
        "깨끗하다는 뜻이 아닙니다. 판정을 믿기 전에 스캔 로그를 확인하세요."
    ),
    "empty_no_manifests": (
        "> **참고: 컴포넌트를 찾지 못했습니다.** BomLens Portal이 읽는 의존성 파일이 "
        "소스에 없어 아무것도 스캔하지 않았습니다. 판정을 통과로 보기 전에 이 빌드 "
        "시스템을 지원하는지 확인하세요."
    ),
}


def _component_outcome_advisory(gate_result: GateResult, language: str = "en") -> str | None:
    """The warning for a scan that found nothing, or ``None`` for an ordinary scan.

    Display only: whether an empty scan fails the build is the
    incomplete-scan axis's decision (``GATE_INCOMPLETE_SCAN_ENABLED``), already
    made by the time this runs. ``None`` also for a scan predating the
    capture, which is unknown rather than either answer.
    """
    table = _COMPONENT_OUTCOME_ADVISORIES_KO if language == "ko" else COMPONENT_OUTCOME_ADVISORIES
    return table.get(gate_result.component_outcome or "")


#: Libraries named in a comment; the rest are counted.
_MAX_LIBRARIES = 10


def _source_match_lines(match: UnconfirmedMatch, t: dict[str, str]) -> list[str]:
    """What a build without a confirmed source match is judged on, and how to
    resolve it. The names come from the match service, so each is cleaned and in
    a code span."""
    pending = "_pending" if match.release_pending else ""
    lines = [f"### {t[f'source_match_title{pending}']}"]
    if not match.blocking:
        none = match.evidence_scan_id is None and not match.release_pending
        return [*lines, t["source_match_no_evidence" if none else "source_match_nothing"]]
    lines.extend([t["source_match_blocking"], ""])
    for library in match.blocking[:_MAX_LIBRARIES]:
        shown = f"{library.name} {library.version}" if library.version else library.name
        why: list[str] = []
        if library.forbidden_licenses:
            names = ", ".join(library.forbidden_licenses)
            why.append(t["source_match_forbidden"].format(names=f"`{clean(names)}`"))
        if library.critical_cves:
            names = ", ".join(library.critical_cves)
            why.append(t["source_match_cves"].format(names=f"`{clean(names)}`"))
        if library.malicious:
            why.append(t["source_match_malicious"])
        when = library.scan_created_at
        found = (
            f" ({t['source_match_from'].format(date=when.date().isoformat())})" if when else ""
        )
        lines.append(f"- `{clean(shown)}` `{clean(library.purl)}`: {', '.join(why)}{found}")
    left = len(match.blocking) - _MAX_LIBRARIES
    if left > 0:
        lines.append(f"- {t['remaining'].format(count=left)}")
    return [*lines, "", t[f"source_match_resolve{pending}"]]


def build_pr_comment_markdown(
    *,
    gate_result: GateResult,
    summary: CommentSummary,
) -> str:
    """Render the Markdown body of the SCA comment.

    The output begins with :data:`COMMENT_MARKER` so the create-or-update
    path can find an existing comment without parsing user-controlled
    content.
    """
    sev = summary.severity_distribution
    lic = summary.license_distribution

    language = summary.language
    t = words(language)
    lines: list[str] = []
    lines.append(COMMENT_MARKER)
    lines.append(f"## {PRODUCT_NAME} {t['report_title']}")
    lines.append("")
    if summary.commit_status is not None:
        lines.extend(_commit_status_lines(summary.commit_status, language))
    lines.append(f"**{t['gate']}**: **{_gate_badge(gate_result.gate)}**")
    if gate_result.reason:
        lines.append(f"**{t['reason']}**: {gate_result.reason}")
    advisory = _reachable_mode_advisory(gate_result, language)
    if advisory:
        lines.append(advisory)
    empty_advisory = _component_outcome_advisory(gate_result, language)
    if empty_advisory:
        lines.append("")
        lines.append(empty_advisory)
    if gate_result.source_match is not None:
        lines.extend(["", *_source_match_lines(gate_result.source_match, t)])
    lines.append("")

    lines.append(f"**{t['components']}**: {summary.components_count}")
    lines.append("")

    lines.append(f"### {t['vulnerabilities']}")
    for level, glyph in (("critical", "[!]"), ("high", "[H]"), ("medium", "[M]"), ("low", "[L]")):
        lines.append(_format_severity_line(t[level], glyph, int(sev.get(level, 0))))
    if summary.released_count:
        lines.append(f"- {t['released_left_out'].format(count=summary.released_count)}")
    lines.append("")

    lines.append(f"### {t['licenses']}")
    for kind in ("allowed", "conditional", "forbidden"):
        lines.append(f"- {t[kind]}: {int(lic.get(kind, 0))}")
    lines.append("")

    # v2.2 2.2-a3 — recommended upgrades ("finding → action"). Only rendered
    # when the engine found at least one actionable upgrade so a clean PR
    # doesn't carry an empty section.
    if summary.recommended_upgrades:
        lines.append(f"### {t['upgrades']}")
        for rec in summary.recommended_upgrades:
            marker = t["direct"] if rec.direct else ""
            cve_note = ""
            if rec.cve_ids:
                cve_note = f" — fixes {', '.join(rec.cve_ids)}"
            if rec.cve_ids and language == "ko":
                cve_note = f" (해결: {', '.join(rec.cve_ids)})"
            # `component current → recommended` with a severity tag. All values
            # are package/version/CVE-id tokens (no untrusted free text).
            lines.append(
                f"- `{rec.component_name}` "
                f"{rec.current_version} → **{rec.recommended_version}** "
                f"[{rec.max_severity}]{marker}{cve_note}"
            )
        lines.append("")

    if summary.project_url:
        # Markdown auto-links bare URLs, but an explicit anchor reads better
        # in PR review tools that don't auto-link.
        lines.append(f"[{t['full_report']}]({summary.project_url})")
        lines.append("")

    return "\n".join(lines)


def _preview(body: str, *, max_chars: int = 280) -> str:
    """First N chars of ``body`` for response payloads / logs."""
    if len(body) <= max_chars:
        return body
    # Trim on a whitespace boundary so the preview is a clean prefix.
    cut = body[:max_chars]
    space = cut.rfind(" ")
    if space > max_chars * 0.6:
        cut = cut[:space]
    return cut + "..."


# ---------------------------------------------------------------------------
# Forge clients
# ---------------------------------------------------------------------------
#
# The GitHub and GitLab clients moved to ``integrations.vcs`` in unit 4-07
# (``GitHubAdapter`` and ``GitLabAdapter``, ``upsert_change_note``) without a
# change to a URL, header, verb, timeout or message. The two forges still
# differ in the auth header, in the verb an update uses, and in whether a
# comment is addressed on its own or under the request it belongs to; those
# differences now live in the adapters rather than in two code paths here.
# This module keeps the comment body, the marker and the dispatch, and calls
# the adapter with the deployment default connection (the environment
# variable tokens), which behaves exactly as before.


def _auth_headers(token: str) -> dict[str, str]:
    """Standard GitHub REST headers. Token is in-memory only."""
    return github_headers(token, _USER_AGENT)


def _gitlab_auth_headers(token: str) -> dict[str, str]:
    """GitLab REST headers. Token is in-memory only, never logged."""
    return gitlab_headers(token, _USER_AGENT)


def deployment_default_credential(provider: str, token: str) -> VcsCredential:
    """The environment variable token as a connection (plan row 4-07).

    The API base is the one this module always used: the fixed public GitHub
    API, or ``GITLAB_API_BASE`` read at call time.
    """
    if provider == "gitlab":
        return VcsCredential(
            host_kind="gitlab",
            api_base_url=gitlab_api_base(),
            token=token,
            source="deployment_default",
        )
    return VcsCredential(
        host_kind="github",
        api_base_url=GITHUB_API_BASE,
        token=token,
        source="deployment_default",
    )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PostedComment:
    """Outcome of a posted (or simulated) PR comment."""

    status: Literal["posted", "updated", "dry_run"]
    comment_id: int | None
    comment_url: str | None
    body_preview: str


async def post_pr_comment(
    *,
    repo_full_name: str,
    pr_number: int,
    gate_result: GateResult,
    summary: CommentSummary,
    github_token: str | None,
    provider: str = "github",
    dry_run: bool = False,
    http_client: httpx.AsyncClient | None = None,
) -> PostedComment:
    """Render the SCA Markdown comment and (optionally) post it to GitHub.

    Parameters
    ----------
    repo_full_name:
        ``owner/repo``. The schema layer validates the shape; we trust it
        here.
    pr_number:
        GitHub PR number.
    gate_result:
        Verdict produced by :func:`services.policy_gate.evaluate_gate`.
    summary:
        Component / severity / license counts the comment body needs.
    github_token:
        Bearer token used for ``Authorization``. Required when
        ``dry_run=False``; ignored otherwise. NEVER logged.
    dry_run:
        When ``True`` (default in tests) we render the body and return it
        without calling GitHub. The default in production is ``False``.
    http_client:
        Optional injected client. The integration tests pass an
        ``httpx.MockTransport`` here so they can assert the request shape
        without going to the network.
    """
    body = build_pr_comment_markdown(gate_result=gate_result, summary=summary)
    body_preview = _preview(body)

    if dry_run:
        log.info(
            "sca_comment.dry_run",
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            gate=gate_result.gate,
            body_chars=len(body),
        )
        return PostedComment(
            status="dry_run",
            comment_id=None,
            comment_url=None,
            body_preview=body_preview,
        )

    if not github_token:
        # Caller must provide a token for the live path. We do not surface
        # the absence of the env var in the response — only that a token was
        # required.
        raise SCACommentUnauthorized(f"{provider} token required for non-dry-run posts")

    credential = deployment_default_credential(provider, github_token)
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=_HTTP_TIMEOUT_SECONDS)
    try:
        adapter = adapter_for(credential, http_client=client, agent="sca-comment")
        try:
            result = await adapter.upsert_change_note(
                repo_full_name=repo_full_name,
                number=pr_number,
                body=body,
                marker=COMMENT_MARKER,
            )
        except VcsUnauthorized as exc:
            raise SCACommentUnauthorized(str(exc)) from exc
        except VcsError as exc:
            raise SCACommentBadGateway(str(exc)) from exc

        if result.status == "updated":
            log.info(
                "sca_comment.updated",
                provider=provider,
                repo_full_name=repo_full_name,
                pr_number=pr_number,
                comment_id=result.note_id,
                gate=gate_result.gate,
            )
        else:
            log.info(
                "sca_comment.posted",
                provider=provider,
                repo_full_name=repo_full_name,
                pr_number=pr_number,
                comment_id=result.note_id,
                gate=gate_result.gate,
            )
        return PostedComment(
            status=result.status,
            comment_id=result.note_id,
            comment_url=result.url,
            body_preview=body_preview,
        )
    finally:
        if owns_client:
            await client.aclose()


__all__ = [
    "COMMENT_MARKER",
    "COMPONENT_OUTCOME_ADVISORIES",
    "CommentSummary",
    "PostedComment",
    "RecommendedUpgrade",
    "SCACommentBadGateway",
    "SCACommentError",
    "SCACommentRepositoryMismatch",
    "SCACommentUnauthorized",
    "assert_comment_repository",
    "build_pr_comment_markdown",
    "deployment_default_credential",
    "post_pr_comment",
]
