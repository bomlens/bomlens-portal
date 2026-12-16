# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The pure parts of the portal's own scan judgment (stage 2b-09a): the
verdict unit's target, the person's verdict in a transition, the reserved
tool family, and the save steps that run again while a cut-over pair is busy.
The judgment itself runs on Postgres in
``tests/integration/scan/test_sca_portal_judgment_db.py``."""

from __future__ import annotations

import ast
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from integrations.sarif.targets import normalize_tool_family
from services import security_finding_judgment as judgment
from services.sca_portal_judgment import TOOL_FAMILY, _with_verdicts, unit_scan_target

BACKEND = Path(__file__).resolve().parents[3]
T0 = datetime(2026, 12, 1, tzinfo=UTC)


# ---------------------------------------------------------------------------
# The unit's target
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        ("alpine:3.19", "container:docker.io/library/alpine"),
        ("docker.io/library/alpine@sha256:" + "a" * 64, "container:docker.io/library/alpine"),
        ("registry.example:5000/team/app:1.2", "container:registry.example:5000/team/app"),
        ("user:secret@registry.example/app:1", "container:"),
        (None, "container:"),
    ],
)
def test_a_container_unit_is_the_image_repository(image: str | None, expected: str) -> None:
    assert (
        unit_scan_target("container", scan_metadata={"image_ref": image}, input_document=None)
        == expected
    )


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        (
            {"subject_purl": "pkg:maven/org.example/app@1.4.0?type=jar#sub", "subject": "app"},
            "sbom:purl:pkg:maven/org.example/app",
        ),
        (
            {"subject_purl": "pkg:npm/%40scope/app@2.0.0", "subject": "x"},
            "sbom:purl:pkg:npm/%40scope/app",
        ),
        ({"subject_purl": "not a purl", "subject": "record-input"}, "sbom:name:record-input"),
        ({"subject": "  portal  "}, "sbom:name:portal"),
        ({}, "sbom:"),
        (None, "sbom:"),
    ],
)
def test_an_sbom_unit_is_its_subject_without_version(
    document: dict[str, str] | None, expected: str
) -> None:
    assert unit_scan_target("sbom", scan_metadata=None, input_document=document) == expected


def test_an_uploaded_document_records_its_subject_purl() -> None:
    """What the SBOM unit reads, recorded at ingest from the document."""
    import json

    from services.scan_inputs import summarize_input_document

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "type": "application",
                "name": "app",
                "version": "1.4.0",
                "purl": "pkg:maven/org.example/app@1.4.0",
            }
        },
        "components": [],
    }
    summary = summarize_input_document(json.dumps(document).encode())
    assert summary is not None
    assert summary["subject_purl"] == "pkg:maven/org.example/app@1.4.0"
    assert (
        unit_scan_target("sbom", scan_metadata=None, input_document=summary)
        == "sbom:purl:pkg:maven/org.example/app"
    )


def test_a_source_unit_is_the_project_and_kinds_never_share_a_target() -> None:
    assert unit_scan_target("source", scan_metadata=None, input_document=None) == "source:"
    assert unit_scan_target("source", scan_metadata=None, input_document=None) != unit_scan_target(
        "sbom", scan_metadata=None, input_document=None
    )


def test_a_long_target_keeps_its_kind_within_the_column() -> None:
    first = unit_scan_target("sbom", scan_metadata=None, input_document={"subject": "a" * 400})
    second = unit_scan_target("sbom", scan_metadata=None, input_document={"subject": "b" * 400})
    assert first.startswith("sbom:sha256:") and len(first) <= 255
    assert first != second


def test_an_upload_never_lands_in_the_portals_units() -> None:
    # An upload's family is always lower case; the portal's is not.
    assert TOOL_FAMILY != TOOL_FAMILY.lower()
    for name in (TOOL_FAMILY, "bomlens-portal", "BomLens Portal 1.0", "BOMLENS PORTAL"):
        family = normalize_tool_family(name)
        assert family == family.lower() and family != TOOL_FAMILY


# ---------------------------------------------------------------------------
# The person's verdict in a transition
# ---------------------------------------------------------------------------


def _row(status: str | None, **extra: object) -> judgment.FindingRow:
    return judgment.FindingRow(
        id=uuid.uuid4(),
        check_type="sca",
        rule_id="CVE-2021-44906",
        status=status,
        first_seen_at=T0,
        **extra,  # type: ignore[arg-type]
    )


def _new(row: judgment.FindingRow, at: datetime) -> judgment.FindingTransition:
    return judgment.FindingTransition(
        finding_id=row.id,
        kind=judgment.TRANSITION_NEW,
        status="new",
        first_detected_at=at,
        sla_started_at=at,
        resolved_at=None,
        resolution_context=None,
        reopened_count=0,
    )


def _reopen(row: judgment.FindingRow) -> judgment.FindingTransition:
    return judgment.FindingTransition(
        finding_id=row.id,
        kind=judgment.TRANSITION_REOPEN,
        status="new",
        first_detected_at=T0,
        sla_started_at=T0,
        resolved_at=None,
        resolution_context=None,
        reopened_count=1,
    )


def _fixed(row: judgment.FindingRow, context: str = "general") -> judgment.FindingTransition:
    return judgment.FindingTransition(
        finding_id=row.id,
        kind=judgment.TRANSITION_FIXED,
        status="fixed",
        first_detected_at=T0,
        sla_started_at=T0,
        resolved_at=T0,
        resolution_context=context,
        reopened_count=0,
    )


@pytest.mark.parametrize(
    ("verdict", "status"),
    [
        (None, "new"),
        ("fixed", "new"),
        ("analyzing", "analyzing"),
        ("exploitable", "exploitable"),
        ("not_affected", "not_affected"),
        ("suppressed", "suppressed"),
    ],
)
def test_a_finding_opens_and_reopens_with_the_persons_verdict(
    verdict: str | None, status: str
) -> None:
    first, again = _row(None), _row("fixed")
    rows = {first.id: first, again.id: again}
    verdicts = {first.id: verdict, again.id: verdict}
    result = _with_verdicts([_new(first, T0), _reopen(again)], rows, verdicts, rejudged=False)
    assert [item.status for item in result] == [status, status]


def test_an_opening_keeps_the_earlier_clock_of_the_row() -> None:
    earlier = T0 - timedelta(days=30)
    carried = _row(None, first_detected_at=earlier, sla_started_at=earlier)
    fresh = _row(None)
    rows = {carried.id: carried, fresh.id: fresh}
    result = _with_verdicts([_new(carried, T0), _new(fresh, T0)], rows, {}, rejudged=False)
    assert [(i.first_detected_at, i.sla_started_at) for i in result] == [
        (earlier, earlier),
        (T0, T0),
    ]


def test_a_rejudged_run_withdraws_and_a_new_run_fixes() -> None:
    gone, replaced = _row("new"), _row("new")
    rows = {gone.id: gone, replaced.id: replaced}
    items = [_fixed(gone), _fixed(replaced, judgment.CONTEXT_SUPERSEDED)]
    again = _with_verdicts(items, rows, {}, rejudged=True)
    assert [i.resolution_context for i in again] == ["advisory_withdrawn", "superseded"]
    first = _with_verdicts(items, rows, {}, rejudged=False)
    assert [i.resolution_context for i in first] == ["general", "superseded"]


# ---------------------------------------------------------------------------
# The save steps of the scan tasks
# ---------------------------------------------------------------------------

#: Module and the save calls that must run inside ``run_save_step``.
SAVE_SITES = {
    "tasks/scan_source.py": "persist_trivy_findings",
    "tasks/ingest_sbom.py": "persist_trivy_findings",
    "tasks/bomlens_result.py": "persist_trivy_findings",
    "tasks/scan_container.py": "_persist_trivy_report",
}


def _save_step_problems(source: str, call_name: str) -> list[str]:
    """Each call of ``call_name`` must sit in a nested function that the
    enclosing function hands to ``run_save_step``."""
    tree = ast.parse(source)
    problems: list[str] = []
    for outer in ast.walk(tree):
        if not isinstance(outer, ast.FunctionDef):
            continue
        handed = {
            arg.id
            for node in ast.walk(outer)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "run_save_step"
            for arg in node.args
            if isinstance(arg, ast.Name)
        }
        for inner in outer.body:
            if not isinstance(inner, ast.FunctionDef):
                continue
            calls = [
                node
                for node in ast.walk(inner)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == call_name
            ]
            if calls and inner.name not in handed:
                problems.append(f"{outer.name}.{inner.name} is not run by run_save_step")
    nested = {
        id(node)
        for outer in ast.walk(tree)
        if isinstance(outer, ast.FunctionDef)
        for inner in outer.body
        if isinstance(inner, ast.FunctionDef)
        for node in ast.walk(inner)
    }
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == call_name
            and id(node) not in nested
        ):
            problems.append(f"line {node.lineno}: {call_name} outside a save step")
    return problems


@pytest.mark.parametrize(("module", "call_name"), sorted(SAVE_SITES.items()))
def test_each_scan_task_saves_through_the_retried_step(module: str, call_name: str) -> None:
    source = (BACKEND / module).read_text(encoding="utf-8")
    assert f"{call_name}(" in source
    assert _save_step_problems(source, call_name) == []


def test_the_save_step_check_sees_a_bare_save() -> None:
    bare = "def pipeline():\n" "    with scope() as s:\n" "        persist_trivy_findings(s)\n"
    unhanded = (
        "def pipeline():\n" "    def save():\n" "        persist_trivy_findings(s)\n" "    save()\n"
    )
    assert _save_step_problems(bare, "persist_trivy_findings") == [
        "line 3: persist_trivy_findings outside a save step"
    ]
    assert _save_step_problems(unhanded, "persist_trivy_findings") == [
        "pipeline.save is not run by run_save_step"
    ]
