# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The verdict accessor (unit 2b-04) against the vocabularies it shares.

Hardening rule 2: a value set that lives in two places is imported from both
and compared. Here: the moving columns (accessor, migration 0110's write ban,
the rescan inheritance), the column each one reads on the identity row, the
open set per gate (vocabulary, accessor, SLA module, build gate), the read
modes (vocabulary, accessor type, call site table), and the resolution a
person's move writes (accessor, stage 2a transition rules). The live-database
half, including the rebuilt partial index predicate, is
``tests/integration/test_sca_verdict_accessor.py``.

No frontend mirror: the web client reads ``status`` from the API and keeps no
open set of its own (``apps/frontend/src/features/projects/devsecops/
findingsVocabulary.ts`` mirrors the gate ban list, which 2b-08a changes).
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import typing
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest

from models import SecurityFinding, VulnerabilityFinding
from models import security_finding_vocab as vocab
from models.security_check_vocab import CHECK_TYPE_VALUES
from services import sca_verdict
from services.policy_gate import _CLOSED_FINDING_STATUSES
from services.security_finding_sla import is_open as sla_is_open
from services.security_finding_transition import resolution_after

BACKEND = Path(__file__).resolve().parents[2]
_MIGRATION = BACKEND / "alembic" / "versions" / "0110_sca_verdict_finding_layer.py"


@pytest.fixture(scope="module")
def m() -> ModuleType:
    spec = importlib.util.spec_from_file_location("sca_verdict_0110", _MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# Columns
# ---------------------------------------------------------------------------


def test_moving_columns_are_the_write_ban_columns(m: ModuleType) -> None:
    assert sca_verdict.MOVED_SNAPSHOT_COLUMNS == m._MOVED_SNAPSHOT_COLUMNS
    assert len(set(sca_verdict.MOVED_SNAPSHOT_COLUMNS)) == len(sca_verdict.MOVED_SNAPSHOT_COLUMNS)


def test_each_moving_column_reads_an_identity_column() -> None:
    snapshot = set(VulnerabilityFinding.__table__.columns.keys())
    finding = set(SecurityFinding.__table__.columns.keys())
    assert set(sca_verdict.FINDING_COLUMN_OF) == set(sca_verdict.MOVED_SNAPSHOT_COLUMNS)
    for snap, ident in sca_verdict.FINDING_COLUMN_OF.items():
        # Dropped from the scan row by migration 0117 (stage 2b-17): the
        # identity row's column is the only one left.
        assert snap not in snapshot, snap
        assert ident in finding, ident
    # The person's status and date, not the lifecycle's.
    assert sca_verdict.FINDING_COLUMN_OF["status"] == "verdict_status"
    assert sca_verdict.FINDING_COLUMN_OF["due_on"] == "committed_due_on"
    renamed = {k for k, v in sca_verdict.FINDING_COLUMN_OF.items() if k != v}
    assert renamed == {"status", "due_on"}


def test_the_view_exposes_every_moving_column() -> None:
    for mode in vocab.VERDICT_READ_MODES:
        view = sca_verdict.verdict_view(mode)  # type: ignore[arg-type]
        names = set(view.c.keys())
        assert set(sca_verdict.MOVED_SNAPSHOT_COLUMNS) <= names
        assert {"vulnerability_finding_id", "scan_id", "cut_over", "resolved_at"} <= names
        assert "analysis_response" not in names


# ---------------------------------------------------------------------------
# Read modes
# ---------------------------------------------------------------------------


def test_read_modes() -> None:
    assert vocab.VERDICT_READ_MODES == ("scan_pinned", "current")
    assert {vocab.VERDICT_READ_SCAN_PINNED, vocab.VERDICT_READ_CURRENT} == set(
        vocab.VERDICT_READ_MODES
    )
    assert set(typing.get_args(sca_verdict.ReadMode)) == set(vocab.VERDICT_READ_MODES)
    for modes in sca_verdict.SITE_READ_MODES.values():
        assert modes and modes <= set(vocab.VERDICT_READ_MODES)


def test_the_read_mode_is_required_and_checked() -> None:
    with pytest.raises(TypeError):
        sca_verdict.verdict_view()  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="read mode"):
        sca_verdict.verdict_view("latest")  # type: ignore[arg-type]


def test_site_table_names_the_json_sites() -> None:
    sites = json.loads(
        (BACKEND / "tests" / "unit" / "judgment_read_sites.json").read_text(encoding="utf-8")
    )
    listed = {entry["module"] for entry in sites["sites"]}
    # A site its unit moved has left the list and calls the view instead.
    from tests.unit.test_judgment_read_sites import moved_site_modes

    assert set(sca_verdict.SITE_READ_MODES) <= listed | set(moved_site_modes())


# ---------------------------------------------------------------------------
# Open sets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("gate", vocab.PACKAGE_CHECK_TYPES)
def test_open_set_is_the_build_gates_complement(gate: str) -> None:
    """The build gate has always counted every status but
    ``_CLOSED_FINDING_STATUSES`` as open; the SLA open set of a package gate
    is that complement. ``suppressed`` is open in both."""
    always, while_unresolved = sca_verdict.open_statuses(gate)
    assert set(always) | set(while_unresolved) == set(vocab.SLA_OPEN_STATUSES_BY_GATE[gate])
    assert set(vocab.FINDING_STATUS_VALUES) - set(always) - set(while_unresolved) == set(
        _CLOSED_FINDING_STATUSES
    )
    assert while_unresolved == vocab.OPEN_WHILE_UNRESOLVED_STATUSES == ("suppressed",)


def test_the_sla_sweep_reads_the_accessors_open_set() -> None:
    """Unit 2b-09b moved the SCA sweep to the accessor: it keeps no closed set
    of its own and asks the accessor's open condition."""
    from tasks import vuln_sla_sweep

    assert not hasattr(vuln_sla_sweep, "_CLOSED_FINDING_STATUSES")
    assert vuln_sla_sweep.package_open_condition is sca_verdict.package_open_condition


@pytest.mark.parametrize("gate", sorted(set(CHECK_TYPE_VALUES) - set(vocab.PACKAGE_CHECK_TYPES)))
def test_open_sets_exist_for_package_gates_only(gate: str) -> None:
    with pytest.raises(ValueError, match="package gates"):
        sca_verdict.open_statuses(gate)


@pytest.mark.parametrize("gate", vocab.PACKAGE_CHECK_TYPES)
@pytest.mark.parametrize("status", vocab.FINDING_STATUS_VALUES)
@pytest.mark.parametrize("resolved_at", [None, datetime(2026, 12, 1, tzinfo=UTC)])
def test_is_open_agrees_with_the_sla_module(
    gate: str, status: str, resolved_at: datetime | None
) -> None:
    assert sca_verdict.is_open(gate, status, resolved_at) == sla_is_open(gate, status, resolved_at)


def test_a_null_status_is_open() -> None:
    assert sca_verdict.is_open("sca", None, None) is True


def _compiled(condition: object) -> str:
    from sqlalchemy.dialects import postgresql

    return str(
        condition.compile(  # type: ignore[attr-defined]
            dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}
        )
    )


@pytest.mark.parametrize("gate", vocab.PACKAGE_CHECK_TYPES)
def test_the_package_open_condition_is_each_package_gates(gate: str) -> None:
    """Readers that span scan kinds (units 2b-05a, 2b-05b) count every
    package gate by one condition; it is each gate's own."""
    view = sca_verdict.verdict_view("current")
    assert _compiled(sca_verdict.package_open_condition(view)) == _compiled(
        sca_verdict.open_condition(view, gate)
    )


def test_the_package_open_condition_refuses_diverging_gates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    diverged = dict(vocab.SLA_OPEN_STATUSES_BY_GATE)
    diverged["container"] = ("new",)
    monkeypatch.setattr(sca_verdict, "SLA_OPEN_STATUSES_BY_GATE", diverged)
    with pytest.raises(ValueError, match="no longer share one open set"):
        sca_verdict.package_open_condition(sca_verdict.verdict_view("current"))


# ---------------------------------------------------------------------------
# What a person's move writes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("target", vocab.FINDING_STATUS_VALUES)
def test_lifecycle_resolution_is_the_stage_2a_rule(target: str) -> None:
    now = datetime(2026, 12, 15, 9, tzinfo=UTC)
    earlier = datetime(2026, 12, 1, tzinfo=UTC)
    theirs = resolution_after(
        target=target,
        secret=False,
        now=now,
        confirmed_by=None,
        confirmed_at=None,
        note=None,
        resolved_at=earlier,
        resolution_context="general",
    )
    ours = sca_verdict.lifecycle_resolution(target, now)
    # "Untouched" (an empty dict) is what keeping the row's own values means.
    expected = {"resolved_at": theirs.resolved_at, "resolution_context": theirs.resolution_context}
    assert {"resolved_at": earlier, "resolution_context": "general", **ours} == expected


@pytest.mark.parametrize(
    ("status", "verdict", "auto"),
    [
        ("fixed", None, True),
        ("fixed", "analyzing", True),
        ("fixed", "fixed", False),
        ("new", None, False),
        (None, "fixed", False),
        ("suppressed", "suppressed", False),
    ],
)
def test_auto_resolved(status: str | None, verdict: str | None, auto: bool) -> None:
    assert sca_verdict.is_auto_resolved(status, verdict) is auto


def test_the_matrix_is_the_sca_workflow() -> None:
    from services.vulnerability_service import STATUS_TRANSITIONS

    for current, targets in STATUS_TRANSITIONS.items():
        for target in vocab.FINDING_STATUS_VALUES:
            if target in targets:
                sca_verdict.assert_matrix(current, target)
            else:
                with pytest.raises(sca_verdict.VerdictTransitionInvalid) as exc:
                    sca_verdict.assert_matrix(current, target)
                assert exc.value.allowed_to == sorted(targets)


# ---------------------------------------------------------------------------
# Import order
# ---------------------------------------------------------------------------


def test_importing_the_accessor_pulls_in_none_of_its_future_importers() -> None:
    """The sites that will import the accessor are imported lazily by it, so
    unit 2b-05 to 2b-09 can import it from those modules without a cycle."""
    code = (
        "import sys; import services.sca_verdict; "
        "print(','.join(sorted(m for m in ("
        "'services.vulnerability_service', 'services.policy_gate', "
        "'services.security_check_ingest_service', 'services.security_finding_transition', "
        "'services.security_finding_ingest', 'services.security_finding_write_service'"
        ") if m in sys.modules)))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        cwd=BACKEND,
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.strip() == ""
