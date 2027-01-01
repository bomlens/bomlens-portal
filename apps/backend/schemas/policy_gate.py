# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Policy gate response schemas — Phase 5 PR #17.

The policy gate is the build-blocking decision the CI pipeline asks the
portal to make: based on the project's most recent successful scan, should
this build pass or fail?

Two HTTP shapes live here:

- :class:`GateResultResponse` — body of
  ``GET /v1/projects/{project_id}/gate-result``. Mirrors
  :class:`services.policy_gate.GateResult` but carries datetimes in ISO-8601
  rather than Python ``datetime`` objects so OpenAPI documents the wire
  format precisely.

- :class:`PostPRCommentRequest` / :class:`PostPRCommentResponse` — request +
  response for ``POST /v1/scans/{scan_id}/post-pr-comment``. The endpoint
  posts (or updates) a Markdown comment on a GitHub PR; the request carries
  the SCM context the CI runner already knows.

Closed-enum mirrors are kept in lock-step with
:data:`services.policy_gate.GateOutcome`.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
    model_validator,
)

from core.config import block_priority_enabled

GateOutcome = Literal["pass", "fail"]

#: ``source_match_results.reason``, held together by
#: ``tests/unit/test_source_match_gate.py``.
SourceMatchReason = Literal[
    "service_unavailable",
    "merge_failed",
    "no_result",
    "precheck_failed",
    "paused_after_failures",
    "timed_out",
    "carry_failed",
    "evidence_too_large",
    "no_time_left",
    "project_disabled",
    "registration_disabled",
    "registration_deleted",
]
#: Libraries listed in an answer. ``blocking_count`` has all of them.
MAX_BLOCKING_LIBRARIES = 50


# ---------------------------------------------------------------------------
# GET /v1/projects/{project_id}/gate-result
# ---------------------------------------------------------------------------


class GateCheckCounts(BaseModel):
    """Findings by severity."""

    critical: int = Field(ge=0)
    high: int = Field(ge=0)
    medium: int = Field(ge=0)
    low: int = Field(ge=0)
    info: int = Field(ge=0)
    unknown: int = Field(ge=0)


class GateCheckPolicySource(BaseModel):
    """Where one effective policy value came from."""

    origin: Literal["group", "organization", "default"]
    group_id: uuid.UUID | None = Field(
        default=None, description="The group whose row decided, for origin `group`."
    )
    floored_group_id: uuid.UUID | None = Field(
        default=None,
        description=(
            "Set when the nearest group set a looser value that the " "organization floor overrode."
        ),
    )


#: The fields ``BLOCK_PRIORITY_ENABLED`` switches on a gate check (unit
#: 4-23). While it is off the answer leaves them out, the policy source of
#: ``block_priority`` included, so it is what it was before they existed.
GATE_CHECK_PRIORITY_FIELDS: tuple[str, ...] = (
    "block_priority",
    "priority_blocking_count",
    "priority_unjudged_count",
)
#: What the OpenAPI document says of ``GateCheck`` fields that exist either
#: way but mean more while the switch is on. While it is off the document
#: has the text from before unit 4-23 (``core.openapi.SWITCHED_DESCRIPTIONS``).
BLOCKING_COUNT_OFF = "`counts` at or above the policy's `block_severity`."
BLOCKING_COUNT_ON = (
    "Findings that count against the gate: `counts` at or above the policy's "
    "`block_severity`, plus `priority_blocking_count`."
)
REASON_CODES_PRIORITY = (
    " With a `block_priority`, `priority_pending` (findings whose priority is not "
    "computed yet; the state is `processing`) and `priority_unavailable` (stored "
    "priorities are off; the state is `no_run`), see `priority_unjudged_count`."
)


class _SwitchedPriorityFields(BaseModel):
    @model_serializer(mode="wrap")
    def _without_switched_off_fields(  # type: ignore[no-untyped-def]
        self, handler: SerializerFunctionWrapHandler
    ):
        data = handler(self)
        if isinstance(data, dict) and not block_priority_enabled():
            for name in GATE_CHECK_PRIORITY_FIELDS:
                data.pop(name, None)
            sources = data.get("sources")
            if isinstance(sources, dict):
                sources.pop("block_priority", None)
        return data


class GateCheckPolicy(_SwitchedPriorityFields):
    """The gate's effective policy and where each value came from."""

    block_severity: str
    block_priority: str | None = Field(
        default=None,
        description=(
            "The stored finding priority at or above which a finding also "
            "counts, besides `block_severity`; null for no priority threshold. "
            "Present only while BLOCK_PRIORITY_ENABLED is on."
        ),
    )
    enforcement_mode: Literal["observe", "warn", "block"]
    missing_run_mode: str
    commit_status_enforcement_mode: str = Field(
        description=(
            "What a posted commit status would enforce: `enforcement_mode`, or "
            "`observe` for a gate capped by `commit_status_observe_reason`."
        )
    )
    commit_status_observe_reason: str | None = None
    sources: dict[str, GateCheckPolicySource] = Field(
        description="Per field (`block_severity`, `enforcement_mode`, `missing_run_mode`)."
    )


class GateCheck(_SwitchedPriorityFields):
    """One gate's result for the commit or scan asked about."""

    check_type: str
    state: Literal[
        "pass", "violation", "no_run", "processing", "not_applicable", "baseline_sha_mismatch"
    ]
    verdict: Literal["pass", "fail", "pending"] = Field(
        description=(
            "What the state means for a gate that blocks. `no_run` follows "
            "the policy's `missing_run_mode`."
        )
    )
    decides_overall: bool = Field(
        description=(
            "Whether this gate's verdict counts towards `overall` "
            "(`enforcement_mode` is `block`)."
        )
    )
    counts: GateCheckCounts = Field(
        description="Open findings left after closed and excepted ones."
    )
    excepted_counts: GateCheckCounts = Field(description="Open findings an exception released.")
    excepted_count: int = Field(ge=0)
    blocking_count: int = Field(
        ge=0,
        description=BLOCKING_COUNT_ON,
    )
    priority_blocking_count: int = Field(
        default=0,
        ge=0,
        description=(
            "Findings below `block_severity` whose stored priority is at or "
            "above the policy's `block_priority`. Present only while "
            "BLOCK_PRIORITY_ENABLED is on."
        ),
    )
    priority_unjudged_count: int = Field(
        default=0,
        ge=0,
        description=(
            "Findings below `block_severity` whose priority could not be read, so "
            "`block_priority` could not judge them. While it is above 0 the gate "
            "does not pass: nothing else blocking, it is `processing` with reason "
            "`priority_pending`, or `no_run` with reason `priority_unavailable` "
            "while stored priorities are off. Present only while "
            "BLOCK_PRIORITY_ENABLED is on."
        ),
    )
    policy: GateCheckPolicy
    scan_id: uuid.UUID | None = Field(
        default=None, description="The portal scan the SCA gate read; `null` for upload gates."
    )
    run_ids: list[uuid.UUID] = Field(
        description="The SARIF upload runs an upload gate counted; empty for SCA."
    )
    commit_sha: str | None = None
    sha_source: str | None = Field(
        default=None,
        description=(
            "How the commit was established: the scan's own record for SCA, "
            "`caller` for upload gates (the commit the CI reported)."
        ),
    )
    reason_codes: list[str] = Field(
        description=(
            "Why the state is what it is, as codes: `commit_unknown`, "
            "`runs_failed`, `evidence_truncated`, and for SCA the legacy "
            "blockers other than the severity count (`forbidden_license`, "
            "`epss`, `kev`, `eol`, `incomplete_scan`, `malicious`, "
            "`source_match_unverified`), "
            "`scope_excluded` (see `excluded_component_count`) and, in a stored verdict "
            "alone, `too_many_refs` (the commit was asked for as more refs than are kept)."
        )
        + REASON_CODES_PRIORITY
    )
    excluded_component_count: int | None = Field(
        default=None,
        ge=1,
        exclude_if=lambda value: value is None,
        description=(
            "SCA: components with a finding or forbidden license that would have "
            "counted, left out because the BomLens engine marked them "
            "`scope: excluded`. Absent when there is none."
        ),
    )


class GateBlockingLibrary(BaseModel):
    """A library of an earlier source match that still blocks the build."""

    model_config = ConfigDict(from_attributes=True)

    purl: str = Field(description="Package URL with the version the match gave.")
    name: str
    version: str | None = None
    licenses: list[str] = Field(description="Every license the match gave; all of them apply.")
    forbidden_licenses: list[str] = Field(
        description="Those of `licenses` that are forbidden by the policy in force now."
    )
    exception_licenses: list[str] = Field(
        default_factory=list,
        description="The single licenses that make them forbidden. An exception names one "
        "license, not an expression.",
    )
    critical_cves: list[str] = Field(description="Critical CVEs nobody has closed.")
    malicious: bool = Field(
        description="On the malicious-package list, and no waiver of the policy covers it."
    )
    scan_id: uuid.UUID | None = Field(
        default=None, description="The scan that found it. It may have been deleted since."
    )
    scan_created_at: datetime | None = None
    hidden_by: (
        Literal[
            "name_declared",
            "declared_otherwise",
            "excluded_by_decision",
            "decision_not_applied",
        ]
        | None
    ) = Field(
        default=None,
        description="Set when a later match found the library and did not count it: "
        "`name_declared`, a package of its name is declared; `declared_otherwise`, its "
        "package is declared with other licenses; `excluded_by_decision`, a review of the "
        "match took it out; `decision_not_applied`, a review put it in and the scan did not "
        "get that decision.",
    )


class GateSourceMatch(BaseModel):
    """The verdict on the libraries an earlier source match found."""

    state: Literal[
        "unconfirmed",
        "hidden_by_declaration",
        "excluded_by_decision",
        "decision_not_applied",
        "release_pending",
    ] = Field(
        description=(
            "`unconfirmed`: the match could not be confirmed on this scan, which is judged "
            "on the last confirmed one. "
            "`hidden_by_declaration`: the match is confirmed and found a library again that "
            "it does not count, as a package is declared with its name or address; "
            "`hidden_by` says which. "
            "`excluded_by_decision`: a review took a library out of the match, and it blocks "
            "for something that was not part of that review. "
            "`decision_not_applied`: a decision that put a library in was not used in this "
            "scan, and the library still counts. "
            "`release_pending`: source matching is off now, and what an earlier match "
            "found counts until a group administrator releases it."
        )
    )
    reason: SourceMatchReason | None = Field(
        default=None,
        description="Why this scan has no confirmed match. Null when it has one.",
    )
    evidence_ref: str | None = Field(
        default=None,
        description="The branch the evidence is from. Null for the default branch, and "
        "without evidence.",
    )
    evidence_scan_id: uuid.UUID | None = Field(
        default=None, description="The last scan whose match was confirmed. Null without evidence."
    )
    evidence_scan_created_at: datetime | None = None
    blocking_count: int = Field(ge=0, description="Libraries that block the build.")
    blocking: list[GateBlockingLibrary] = Field(
        description=f"The first {MAX_BLOCKING_LIBRARIES} of them, by name."
    )
    how_to_resolve: str | None = Field(
        default=None, description="What to do about a blocked build. Null when nothing blocks."
    )


class GateResultResponse(BaseModel):
    """Build-gate verdict for the project's latest successful scan."""

    model_config = ConfigDict(from_attributes=True)

    gate: GateOutcome = Field(
        description="Overall outcome. ``pass`` when no critical CVEs and no "
        "forbidden licenses are present, otherwise ``fail``.",
    )
    reason: str | None = Field(
        default=None,
        description="Human-readable explanation when ``gate == 'fail'``. ``null`` "
        "for passing builds, except when scope-excluded components were left "
        "out (see ``excluded_component_count``).",
    )
    released_by_exception: int | None = Field(
        default=None,
        ge=0,
        exclude_if=lambda value: value is None,
        description=(
            "Critical findings ``gate`` and ``critical_cve_count`` leave out "
            "because an approved exception released them. Absent where "
            "the organization's gate counts excepted findings."
        ),
    )
    excluded_component_count: int | None = Field(
        default=None,
        ge=0,
        # Left out of the body while the setting is off, so it is unchanged.
        exclude_if=lambda value: value is None,
        description="Components with a finding or forbidden license this verdict "
        "left out because the BomLens engine marked them ``scope: excluded``. "
        "Present only while ``DEPENDENCY_SCOPE_EXCLUDED_ENABLED`` is on; when "
        "above 0 ``reason`` says so, also on a pass.",
    )
    source_match: GateSourceMatch | None = Field(
        default=None,
        # Only a project that uses source matching sees it.
        exclude_if=lambda value: value is None,
        description="Present when the source match of the evaluated scan is not confirmed, or "
        "hides a library that blocks. "
        "``gate`` fails while its ``blocking_count`` is above 0; otherwise ``reason`` says "
        "so on a pass too.",
    )
    matched_eol_count: int = Field(
        default=0,
        ge=0,
        exclude_if=lambda value: value == 0,
        description="Libraries only a source match found that are past end of life. They do "
        "not block before a review, and are not in ``eol_gate_count``.",
    )
    critical_cve_count: int = Field(
        ge=0,
        description="Number of open critical-severity findings on the evaluated "
        "scan. Open = status not in (not_affected, fixed, false_positive).",
    )
    forbidden_license_count: int = Field(
        ge=0,
        description="Distinct component_versions on the evaluated scan that carry "
        "at least one forbidden-classification license.",
    )
    epss_gate_count: int = Field(
        default=0,
        ge=0,
        description="Number of open findings on the evaluated scan whose CVE has an "
        "EPSS score at or above ``epss_threshold``. Always 0 when the EPSS gate is "
        "disabled (``epss_threshold == null``).",
    )
    epss_threshold: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="The active EPSS gate threshold in [0, 1], read from the "
        "``GATE_EPSS_THRESHOLD`` environment variable at evaluation time. ``null`` "
        "when the EPSS gate is disabled (unset/unparseable env), in which case the "
        "gate behaves exactly as the critical-CVE + forbidden-license gate.",
    )
    malicious_component_count: int = Field(
        default=0,
        ge=0,
        description="Distinct components on the evaluated scan that the vendored "
        "OSV MAL- snapshot lists as known-malicious. These block regardless of "
        "severity: a malicious package was published to attack whoever installs "
        "it, so the response is removal plus rotating the credentials the build "
        "could reach, not an upgrade. Not a vulnerability count — these never "
        "appear in ``critical_cve_count`` or any severity total.",
    )
    malicious_scan_assessed: bool = Field(
        default=False,
        description=(
            "Whether this scan's components actually carry malicious verdicts. "
            "``false`` means the scan predates the feature, ran with flagging "
            "off, or hit a snapshot problem — so ``malicious_component_count`` "
            "of 0 says nothing was checked rather than nothing was found. "
            "``true`` on a scan with no components at all (there was nothing "
            "to check)."
        ),
    )
    component_outcome: str | None = Field(
        default=None,
        description=(
            "What the evaluated scan's SBOM contained. `components_found` is "
            "the ordinary case. `empty_no_manifests` and `empty_with_manifests` "
            "both mean the scan produced no components, so a `pass` here is the "
            "absence of anything to judge rather than a clean result, and a CI "
            "consumer must say so instead of printing an all-clear. `null` on a "
            "scan predating this capture: unknown, not either answer."
        ),
    )
    epss_outcome: str = Field(
        default="not_configured",
        description=(
            "What the EPSS axis was able to judge on the evaluated scan. "
            "`not_configured`: no threshold is set, so the axis is off by "
            "choice and `epss_gate_count` of 0 means what it says. "
            "`evaluated`: a threshold is set and every open finding carries a "
            "score, so the count is a complete answer. `partial`: some open "
            "findings carry no score, so a count of 0 does not mean nothing "
            "would have tripped the threshold. `no_data`: not one open "
            "finding carries a score, so the axis decided nothing at all and "
            "a `pass` here is the absence of a verdict rather than a clean "
            "one. A consumer must not print an all-clear for the EPSS axis on "
            "`no_data`, and should qualify it on `partial`."
        ),
    )
    epss_on_missing_data: str = Field(
        default="allow",
        description=(
            "What `GATE_EPSS_ON_MISSING_DATA` told the gate to do when the "
            "EPSS axis decided nothing. `allow` (the default) lets the build "
            "through, which is the historical behaviour; `block` fails it, so "
            "a configured threshold cannot be ignored in silence. `block` "
            "applies to `no_data` only and deliberately not to `partial`: "
            "gaps in EPSS coverage are normal, and an option that fires on a "
            "normal state is one nobody can leave switched on."
        ),
    )
    kev_gate_count: int = Field(
        default=0,
        description=(
            "Open findings whose CVE is listed in the CISA Known Exploited "
            "Vulnerabilities catalog. Always 0 when the KEV axis is off "
            "(`GATE_KEV_ENABLED` unset, the default). Read `kev_outcome` "
            "before treating a 0 as an all-clear."
        ),
    )
    kev_gate_enabled: bool = Field(
        default=False,
        description=(
            "Whether the KEV axis was switched on for this evaluation. When "
            "false, `kev_gate_count` is 0 because nothing was asked, not "
            "because nothing is exploited."
        ),
    )
    kev_outcome: str = Field(
        default="not_configured",
        description=(
            "What the KEV axis was able to judge. `not_configured`: the axis "
            "is off by choice. `evaluated`: every open finding has been "
            "through a KEV catalog sync. `partial`: some findings were "
            "discovered after the last successful sync, so their `kev` flag "
            "is the column default rather than an answer. `no_data`: the KEV "
            "catalog has never synced on this deployment, so every flag is a "
            "default and the axis decided nothing at all."
        ),
    )
    kev_on_missing_data: str = Field(
        default="allow",
        description=(
            "What `GATE_KEV_ON_MISSING_DATA` told the gate to do when the KEV "
            "axis decided nothing. `allow` (default) lets the build through; "
            "`block` fails it. As with EPSS, `block` applies to `no_data` "
            "only, never to `partial`."
        ),
    )
    eol_gate_count: int = Field(
        default=0,
        description=(
            "Components on the evaluated scan whose release line is past end "
            "of life. Always 0 when the EOL axis is off (`GATE_EOL_ENABLED` "
            "unset, the default)."
        ),
    )
    eol_gate_enabled: bool = Field(
        default=False,
        description="Whether the end-of-life axis was switched on for this evaluation.",
    )
    eol_outcome: str = Field(
        default="not_configured",
        description=(
            "What the end-of-life axis was able to judge. `not_configured`: "
            "off by choice. `evaluated`: every component on the scan has a "
            "lifecycle answer. `partial`: some components were never matched "
            "against the lifecycle catalog, which is the ordinary state, "
            "because the catalog covers a curated set of runtimes and "
            "frameworks rather than every dependency. `no_data`: not one "
            "component has an answer, so the axis decided nothing."
        ),
    )
    eol_on_missing_data: str = Field(
        default="allow",
        description=(
            "What `GATE_EOL_ON_MISSING_DATA` told the gate to do when the "
            "end-of-life axis decided nothing. Same semantics as the KEV and "
            "EPSS equivalents."
        ),
    )
    incomplete_scan_gate_enabled: bool = Field(
        default=False,
        description=(
            "Whether the incomplete-scan axis was switched on for this evaluation "
            "(`GATE_INCOMPLETE_SCAN_ENABLED`, off by default)."
        ),
    )
    incomplete_scan_outcome: str = Field(
        default="not_configured",
        description=(
            "What the scan said about its own completeness, by the same rules the "
            "SBOM export uses for its component list. `not_configured`: the axis is "
            "off. `complete`: no recorded failure could have dropped a component. "
            "`incomplete`: SBOM generation fell back to a simpler method, build "
            "preparation or the CocoaPods fill-in degraded, distribution packages "
            "were left out of vulnerability matching, or the scan found nothing "
            "although manifests were present. `unknown`: the scan "
            "cannot vouch for itself (a scan from before the stage record, an "
            "uploaded SBOM, a source with no manifests)."
        ),
    )
    incomplete_scan_basis: str | None = Field(
        default=None,
        description=(
            "Why the outcome is what it is, for example `stage_degraded:prep` or "
            "`empty_with_manifests`. `null` when the axis is off."
        ),
    )
    incomplete_scan_on_unknown: str = Field(
        default="allow",
        description=(
            "What `GATE_INCOMPLETE_SCAN_ON_UNKNOWN` told the gate to do with an "
            "`unknown` outcome: `allow` (default) or `block`. An `incomplete` "
            "outcome fails the build whenever the axis is on."
        ),
    )
    malicious_gate_enforced: bool = Field(
        default=True,
        description="Whether the known-malicious axis was active for this "
        "evaluation (``GATE_MALICIOUS_ENABLED``, on by default). When ``false`` "
        "the count is 0 because nothing was checked, NOT because nothing was "
        "found — consumers must not render that as a clean result.",
    )
    reachable_critical_cve_count: int = Field(
        default=0,
        ge=0,
        description="Subset of the open critical findings on the evaluated scan "
        "that an analyser has additionally proven REACHABLE (reachable IS TRUE), "
        "a priority signal. Always populated; ``0`` when no finding is proven "
        "reachable or no reachability analysis has run. By default this does NOT "
        "change the verdict (it is informational), unless the reachable-only "
        "critical mode is enabled (see ``reachable_gate_enforced``).",
    )
    reachable_gate_enforced: bool = Field(
        default=False,
        description="Whether the opt-in reachable-only critical mode "
        "(``GATE_REACHABLE_CRITICAL_ONLY`` env) was active for this evaluation. "
        "When ``false`` (default) every open critical counts — the legacy "
        "behaviour. When ``true`` the relaxation is requested, but it is "
        "applied SAFELY: it takes effect only on scans actually "
        "reachability-analysed (reachability is Go-only today), and even then it "
        "excludes ONLY criticals PROVEN unreachable — criticals not yet analysed "
        "(reachable IS NULL) keep blocking. On a scan with no reachability "
        "analysis the gate falls back to counting every open critical, so the "
        "flag never silently disables the gate for un-analysed ecosystems.",
    )
    project_id: uuid.UUID
    scan_id: uuid.UUID | None = Field(
        default=None,
        description="ID of the scan the verdict was computed against. ``null`` "
        "when the project has never had a successful scan, in which case "
        "``gate == 'pass'`` is returned by convention (no signal = no block).",
    )
    evaluated_at: datetime = Field(
        description="Server timestamp at which the verdict was computed (UTC, " "ISO-8601).",
    )
    # Unit 4-09, only while ``GATE_CHECKS_ENABLED`` is on. The route leaves
    # the three fields out of the body while it is off, and the OpenAPI
    # document leaves them out too (``core.openapi.SWITCHED_FIELDS``).
    checks: list[GateCheck] | None = Field(
        default=None,
        description=(
            "One entry per gate, in this order: secret_detection, sast, sca, "
            "container, iac, dast. Each is judged on its own evidence and "
            "policy. Exceptions release findings here. Whether `gate` leaves "
            "out the released critical findings too is a setting."
        ),
    )
    overall: Literal["pass", "fail", "pending"] | None = Field(
        default=None,
        description=(
            "The build's answer from `checks`. Only gates whose "
            "`enforcement_mode` is `block` decide: one with verdict `fail` "
            "makes it `fail`, otherwise one with verdict `pending` makes it "
            "`pending`, otherwise `pass`. A `warn` or `observe` gate never "
            "changes it."
        ),
    )
    excepted_count: int | None = Field(
        default=None,
        ge=0,
        description="Findings an exception released, summed over `checks`.",
    )
    view: Literal["snapshot"] | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description=(
            "`snapshot` when the request asked to look at a scan with "
            "`view=snapshot`. Such an answer is for reading, not for a build. "
            "Absent otherwise."
        ),
    )
    current: bool | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description=(
            "With `view`: whether the scan is the current result of the "
            "project, or of the `ref` in the request. Absent otherwise."
        ),
    )


# ---------------------------------------------------------------------------
# POST /v1/scans/{scan_id}/post-pr-comment
# ---------------------------------------------------------------------------


# GitHub repository slugs are "owner/repo" with each segment composed of
# letters, digits, hyphen, underscore, dot. We pin a defensive pattern so
# attackers cannot inject path traversal or encoded URLs into the call we
# make to api.github.com.
_SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._-]*"

#: GitHub is always ``owner/repo``: exactly two segments, and a third would be
#: a path this service has no business constructing.
_GITHUB_SLUG_PATTERN = re.compile(rf"^{_SEGMENT}/{_SEGMENT}$")

#: GitLab projects live under groups that nest, so ``group/subgroup/project``
#: is ordinary and the depth is not fixed. Capped at eight segments: deeper
#: than any real hierarchy, and a bound is what keeps this from being "any
#: number of slashes".
_GITLAB_PATH_PATTERN = re.compile(rf"^{_SEGMENT}(?:/{_SEGMENT}){{1,7}}$")

#: Kept as one name per provider rather than one loose pattern. Widening the
#: GitHub rule to allow more slashes would let ``a/b/c`` through on the GitHub
#: path, where it is not a repository and the request should be refused.
_SLUG_PATTERNS = {
    "github": _GITHUB_SLUG_PATTERN,
    "gitlab": _GITLAB_PATH_PATTERN,
}


class PostPRCommentRequest(BaseModel):
    """CI-side input for ``POST /v1/scans/{scan_id}/post-pr-comment``."""

    provider: Literal["github", "gitlab"] = Field(
        default="github",
        description=(
            "Which forge to comment on. Defaults to `github`, which is what "
            "every caller was before GitLab existed here, so an existing "
            "integration keeps working unchanged. The response says when the "
            "default was used: a GitLab pipeline that omits this field would "
            "otherwise get a GitHub error about a project it never named."
        ),
    )
    repo_full_name: str = Field(
        min_length=3,
        max_length=140,
        description=(
            "The project's full path. The name says `repo` because the whole "
            "surface speaks GitHub, down to `post-pr-comment` in the path; the "
            "format is the provider's. GitHub takes `owner/repo` and nothing "
            "longer. GitLab takes the full path including any groups it nests "
            "under, such as `group/subgroup/project`. Validated per provider "
            "so the service never builds an API path out of a segment count it "
            "did not expect. It must be the repository of the project's "
            "`git_url`, and `PR_COMMENT_REPOSITORIES` must allow it for the "
            "project's group, except in a dry run (422 otherwise)."
        ),
    )
    pr_number: int = Field(
        ge=1,
        le=10_000_000,
        description=(
            "The pull request number on GitHub, or the merge request IID on "
            "GitLab. The IID is the per-project number in the MR's URL, not "
            "the instance-wide `id`."
        ),
    )
    dry_run: bool = Field(
        default=False,
        description="When ``true`` the endpoint builds the Markdown comment but "
        "does not call GitHub. Useful for local CI rehearsals and used by the "
        "default integration tests so they do not require network access.",
    )

    @model_validator(mode="after")
    def _validate_path_for_provider(self) -> PostPRCommentRequest:
        """Check the path against the provider's own shape, not a union of both.

        A single pattern permissive enough for GitLab would accept ``a/b/c`` on
        the GitHub path, which is not a repository, and the service would build
        a request to a URL that means something else.
        """
        pattern = _SLUG_PATTERNS[self.provider]
        if not pattern.match(self.repo_full_name):
            expected = (
                "'owner/repo'"
                if self.provider == "github"
                else "'group/project', with any number of nested groups up to eight segments"
            )
            raise ValueError(
                f"repo_full_name must look like {expected} for provider "
                f"'{self.provider}', with [A-Za-z0-9._-] segments"
            )
        return self


class PostPRCommentResponse(BaseModel):
    """Outcome of a PR-comment post."""

    model_config = ConfigDict(from_attributes=True)

    status: Literal["posted", "updated", "dry_run"]
    comment_id: int | None = Field(
        default=None,
        description="GitHub issue-comment id. ``null`` for ``dry_run`` and on "
        "transport errors that we choose not to surface to the caller.",
    )
    comment_url: str | None = Field(
        default=None,
        description=("Link to the comment: GitHub's `html_url`, or GitLab's `web_url`."),
    )
    provider: Literal["github", "gitlab"] = Field(
        default="github",
        description="Which forge the comment went to.",
    )
    provider_assumed: bool = Field(
        default=False,
        description=(
            "True when the request did not name a provider and `github` was "
            "used. Reported rather than left silent: a GitLab pipeline that "
            "omits the field otherwise receives a GitHub error naming a "
            "project it never mentioned, and nothing says why. The assumption "
            "is fine; an unstated one is not."
        ),
    )
    body_preview: str = Field(
        description="The first 280 characters of the rendered comment body. The "
        "full body is never returned because it can grow large; the preview "
        "is enough for the CI runner to log a sanity check.",
    )
    gate: GateOutcome = Field(
        description="Echo of the gate verdict the comment reports. Lets the CI "
        "runner branch on the build-blocking decision in a single round-trip.",
    )


__all__ = [
    "MAX_BLOCKING_LIBRARIES",
    "GateBlockingLibrary",
    "GateOutcome",
    "GateResultResponse",
    "GateSourceMatch",
    "PostPRCommentRequest",
    "PostPRCommentResponse",
]
