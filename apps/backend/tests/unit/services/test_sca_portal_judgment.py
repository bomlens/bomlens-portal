# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The pure parts of the portal's own scan judgment (stage 2b-09a): the
verdict unit's target, the person's verdict in a transition, the reserved
tool family, and the save steps that run again while a cut-over pair is busy.
The judgment itself runs on Postgres in
``tests/integration/scan/test_sca_portal_judgment_db.py``."""

from __future__ import annotations

import ast
import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from integrations.sarif.targets import normalize_tool_family
from services import security_finding_judgment as judgment
from services.portal_unit_key import container_target, sbom_subject_key
from services.sca_portal_judgment import TOOL_FAMILY, _with_verdicts, unit_scan_target

BACKEND = Path(__file__).resolve().parents[3]
T0 = datetime(2026, 12, 1, tzinfo=UTC)


# ---------------------------------------------------------------------------
# The unit's target
# ---------------------------------------------------------------------------


def _sha(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


LONG_REPOSITORY = "registry.example:5000/" + "a" * 300
LONG_IMAGE = LONG_REPOSITORY + ":1"


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        ("alpine:3.19", "container:docker.io/library/alpine"),
        ("docker.io/library/alpine@sha256:" + "a" * 64, "container:docker.io/library/alpine"),
        ("registry.example:5000/team/app:1.2", "container:registry.example:5000/team/app"),
        # Too long for the column: the digest of the repository as received.
        (LONG_IMAGE, "container:" + _sha(LONG_REPOSITORY)),
        # No unit at all, rather than one catch-all unit for all of them.
        ("user:secret@registry.example/app:1", None),
        ("?only-a-query", None),
        ("", None),
        (None, None),
    ],
)
def test_a_container_unit_is_the_image_repository(image: str | None, expected: str) -> None:
    assert (
        unit_scan_target("container", scan_metadata={"image_ref": image}, input_document=None)
        == expected
    )


def test_tags_of_one_long_repository_share_a_unit() -> None:
    tags = [LONG_IMAGE, LONG_REPOSITORY + ":2", LONG_REPOSITORY + "@sha256:" + "b" * 64]
    assert {container_target(tag) for tag in tags} == {"container:" + _sha(LONG_REPOSITORY)}


def test_two_long_images_never_share_a_unit() -> None:
    other = LONG_IMAGE.replace(":1", ":2").replace("aaa", "aab", 1)
    first = container_target(LONG_IMAGE)
    second = container_target(other)
    assert first is not None and second is not None and first != second


@pytest.mark.parametrize(
    ("purl", "name", "expected"),
    [
        ("pkg:maven/org.example/app@1.4.0?type=jar#sub", "app", "purl:pkg:maven/org.example/app"),
        ("pkg:npm/%40scope/app@2.0.0", "x", "purl:pkg:npm/%40scope/app"),
        ("pkg:generic/app@1?download_url=https://u:p@host/x", None, "purl:pkg:generic/app"),
        ("pkg:generic/https://user:pw@host/app@1", None, "purl:pkg:generic/https://host/app"),
        ("not a purl", "record-input", "name:record-input"),
        (None, "  portal  ", "name:portal"),
        (None, None, None),
        (None, "   ", None),
    ],
)
def test_an_sbom_subject_key_is_its_package_without_version(
    purl: str | None, name: str | None, expected: str | None
) -> None:
    assert sbom_subject_key(purl, name) == expected


def test_a_long_subject_is_the_digest_of_the_whole_value() -> None:
    """Two subjects alike in their first 512 characters (what the summary
    keeps of a text) stay apart: the digest covers the whole value."""
    first, second = "a" * 600 + "x", "a" * 600 + "y"
    assert sbom_subject_key(None, first) == "name:" + _sha(first)
    assert sbom_subject_key(None, first) != sbom_subject_key(None, second)
    assert len(f"sbom:{sbom_subject_key(None, first)}") <= 255


@pytest.mark.parametrize(
    "document",
    [None, {}, {"subject": "app"}, {"subject_key": ""}, {"subject_key": "x" * 300}],
)
def test_an_sbom_without_a_subject_key_has_no_unit(document: dict[str, str] | None) -> None:
    assert unit_scan_target("sbom", scan_metadata=None, input_document=document) is None


def test_an_uploaded_document_records_its_subject_key() -> None:
    """What the SBOM unit reads, recorded at ingest from the unclipped values;
    the purl itself is not kept."""
    import json

    from services.scan_inputs import summarize_input_document

    purl = "pkg:maven/org.example/" + "b" * 600 + "@1.4.0?type=jar"
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {"type": "application", "name": "app", "version": "1.4.0", "purl": purl}
        },
        "components": [],
    }
    summary = summarize_input_document(json.dumps(document).encode())
    assert summary is not None
    assert "subject_purl" not in summary
    assert summary["subject_key"] == "purl:" + _sha("pkg:maven/org.example/" + "b" * 600)
    assert unit_scan_target("sbom", scan_metadata=None, input_document=summary) == (
        "sbom:" + summary["subject_key"]
    )
    spdx = {"spdxVersion": "SPDX-2.3", "name": "firmware", "packages": []}
    spdx_summary = summarize_input_document(json.dumps(spdx).encode())
    assert spdx_summary is not None and spdx_summary["subject_key"] == "name:firmware"


def test_a_source_unit_is_the_project_and_kinds_never_share_a_target() -> None:
    assert unit_scan_target("source", scan_metadata=None, input_document=None) == "source:"
    assert unit_scan_target(
        "sbom", scan_metadata=None, input_document={"subject_key": "name:source"}
    ) != unit_scan_target("source", scan_metadata=None, input_document=None)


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
    enclosing function hands to ``run_save_step``, or to ``apply_decisions``, which
    does (:func:`test_decisions_are_saved_through_the_retried_step`)."""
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
            and node.func.id in ("run_save_step", "apply_decisions")
            for arg in node.args
            if isinstance(arg, ast.Name)
        }
        for inner in ast.walk(outer):
            if not isinstance(inner, ast.FunctionDef) or inner is outer:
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
        for inner in ast.walk(outer)
        if isinstance(inner, ast.FunctionDef) and inner is not outer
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


def test_decisions_are_saved_through_the_retried_step() -> None:
    """``apply_decisions`` is handed a function that saves findings."""
    tree = ast.parse((BACKEND / "tasks/source_match_apply.py").read_text(encoding="utf-8"))
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}

    def calls(root: ast.AST, name: str) -> list[ast.Call]:
        return [
            node
            for node in ast.walk(root)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == name
        ]

    assert len(calls(tree, "swap")) == len(calls(functions["_save"], "swap")) == 1
    [step] = calls(tree, "run_save_step")
    assert len(calls(tree, "_save")) == len(calls(step, "_save")) == 1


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
