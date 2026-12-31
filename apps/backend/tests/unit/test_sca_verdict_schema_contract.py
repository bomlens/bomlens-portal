# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0110 (stage 2b-01) against the vocabulary module and the models.

Hardening rule 2: every value set 0110 writes into SQL also lives in Python,
and this file imports both. The live-database half is
``tests/integration/test_sca_verdict_schema.py``. The SQL strings are read
from the migration module itself, so a value edited in the SQL and not in the
tuple (or the other way round) fails here.
"""

from __future__ import annotations

import ast
import importlib.util
import re
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest

from models import Base, VulnerabilityFinding
from models import security_finding_vocab as vocab
from models.scan import SCAN_KIND_VALUES
from models.security_check import VEX_ORIGIN_MAX_BYTES
from models.security_check_vocab import BASELINE_SOURCE_CHECK_TYPES, CHECK_TYPE_VALUES
from services.security_check_self_scan import CHECK_TYPE_BY_SCAN_KIND
from services.security_finding_sla import is_open

_PATH = (
    Path(__file__).resolve().parents[2]
    / "alembic"
    / "versions"
    / "0110_sca_verdict_finding_layer.py"
)


@pytest.fixture(scope="module")
def m() -> ModuleType:
    spec = importlib.util.spec_from_file_location("sca_verdict_finding_layer_0110", _PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _quoted(sql: str) -> list[str]:
    return re.findall(r"'([^']*)'", sql)


def _constraint(name: str) -> str:
    [constraint] = [
        c for table in Base.metadata.tables.values() for c in table.constraints if c.name == name
    ]
    return str(constraint.sqltext)  # type: ignore[attr-defined]


def _index_where(table: str, name: str) -> str:
    [index] = [i for i in Base.metadata.tables[table].indexes if i.name == name]
    return str(index.dialect_options["postgresql"]["where"])


# ---------------------------------------------------------------------------
# Vocabularies: migration tuple == migration SQL == module == model
# ---------------------------------------------------------------------------


def test_resolution_contexts(m: ModuleType) -> None:
    # 0161 adds one more (test_security_finding_vocab_contract).
    assert (*m._RESOLUTION_CONTEXTS, "identification_review") == vocab.RESOLUTION_CONTEXT_VALUES
    assert _quoted(m._RESOLUTION_CONTEXT_CHECK) == list(m._RESOLUTION_CONTEXTS)
    assert "advisory_withdrawn" in vocab.RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR
    assert set(vocab.RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR) <= set(vocab.RESOLUTION_CONTEXT_VALUES)


def test_observed_by(m: ModuleType) -> None:
    assert m._OBSERVED_BY == vocab.OBSERVED_BY_VALUES
    assert _quoted(m._OBSERVED_BY_CHECK) == list(vocab.OBSERVED_BY_VALUES)
    assert set(_quoted(_constraint("ck_security_findings_observed_by"))) == set(
        vocab.OBSERVED_BY_VALUES
    )
    assert {vocab.OBSERVED_BY_SARIF, vocab.OBSERVED_BY_PORTAL} == set(vocab.OBSERVED_BY_VALUES)
    column = Base.metadata.tables["security_findings"].c.observed_by
    assert column.server_default is not None
    default = str(column.server_default.arg)  # type: ignore[attr-defined]
    assert default == "'{sarif}'::character varying[]"


@pytest.mark.parametrize(
    ("sql_name", "model_name"),
    [
        ("_VERDICT_PACKAGE_ONLY_CHECK", "ck_security_findings_verdict_package_only"),
        ("_PORTAL_PACKAGE_ONLY_CHECK", "ck_security_findings_portal_package_only"),
        (
            "_CUTOVER_PACKAGE_ONLY_CHECK",
            "ck_security_check_judgment_states_cutover_package_only",
        ),
    ],
)
def test_package_gates(m: ModuleType, sql_name: str, model_name: str) -> None:
    assert m._PACKAGE_CHECK_TYPES == vocab.PACKAGE_CHECK_TYPES == BASELINE_SOURCE_CHECK_TYPES
    gates = set(vocab.PACKAGE_CHECK_TYPES)
    sql = getattr(m, sql_name)
    assert gates <= set(_quoted(sql))
    assert gates <= set(_quoted(_constraint(model_name)))
    # No other gate is named.
    assert not (set(_quoted(sql)) & (set(CHECK_TYPE_VALUES) - gates))


def test_vex_origin_cap(m: ModuleType) -> None:
    assert m._VEX_ORIGIN_MAX_BYTES == VEX_ORIGIN_MAX_BYTES
    assert f"<= {VEX_ORIGIN_MAX_BYTES})" in m._VEX_ORIGIN_CHECK
    assert f"<= {VEX_ORIGIN_MAX_BYTES})" in _constraint("ck_security_findings_vex_origin_size")


# ---------------------------------------------------------------------------
# The SLA open set
# ---------------------------------------------------------------------------


def test_open_sets_per_gate() -> None:
    by_gate = vocab.SLA_OPEN_STATUSES_BY_GATE
    assert set(by_gate) == set(CHECK_TYPE_VALUES)
    for gate, statuses in by_gate.items():
        expected = set(vocab.AUTO_RESOLVABLE_STATUSES)
        if gate in vocab.PACKAGE_CHECK_TYPES:
            expected |= {"suppressed"}
        assert set(statuses) == expected, gate
        assert set(statuses) <= set(vocab.FINDING_STATUS_VALUES)
    assert vocab.OPEN_WHILE_UNRESOLVED_STATUSES == ("suppressed",)
    assert vocab.RESOLVED_STATUS not in set().union(*by_gate.values())


def _index_arms(predicate: str) -> tuple[set[str], set[str]]:
    """(statuses open as such, statuses open while resolved_at IS NULL)."""
    always = re.search(r"status IN \(([^)]*)\)", predicate)
    assert always is not None, predicate
    unresolved = re.search(
        r"\(status (?:IN \(([^)]*)\)|= ('[^']*')) AND resolved_at IS NULL\)", predicate
    )
    assert unresolved is not None, predicate
    return set(_quoted(always.group(1))), set(_quoted(unresolved.group(1) or unresolved.group(2)))


def test_open_due_index_predicate(m: ModuleType) -> None:
    """Migration SQL, model and vocabulary name the same two arms, and
    ``due_on IS NOT NULL`` stays in front."""
    expected = (set(vocab.AUTO_RESOLVABLE_STATUSES), set(vocab.OPEN_WHILE_UNRESOLVED_STATUSES))
    sql_where = m._OPEN_DUE_INDEX.split(" WHERE ", 1)[1]
    model_where = _index_where("security_findings", "ix_security_findings_open_due")
    for where in (sql_where, model_where):
        assert where.startswith("due_on IS NOT NULL AND ("), where
        assert _index_arms(where) == expected
    assert m._SLA_OPEN_STATUSES == vocab.AUTO_RESOLVABLE_STATUSES
    assert m._OPEN_WHILE_UNRESOLVED_STATUSES == vocab.OPEN_WHILE_UNRESOLVED_STATUSES


@pytest.mark.parametrize("gate", CHECK_TYPE_VALUES)
@pytest.mark.parametrize("status", [*vocab.FINDING_STATUS_VALUES, None])
@pytest.mark.parametrize("resolved", [False, True])
def test_is_open_follows_the_gate_set(gate: str, status: str | None, resolved: bool) -> None:
    resolved_at = datetime(2026, 12, 1, tzinfo=UTC) if resolved else None
    statuses = vocab.SLA_OPEN_STATUSES_BY_GATE[gate]
    expected = status in statuses and not (
        status in vocab.OPEN_WHILE_UNRESOLVED_STATUSES and resolved
    )
    assert is_open(gate, status, resolved_at) is expected


def test_suppressed_is_open_only_for_a_package_gate_while_unresolved() -> None:
    """The decision itself (D2b-5, section 12 M2), spelled out."""
    assert is_open("sca", "suppressed", None)
    assert is_open("container", "suppressed", None)
    assert not is_open("sca", "suppressed", datetime(2026, 12, 1, tzinfo=UTC))
    assert not is_open("sast", "suppressed", None)
    assert is_open("sast", "new", datetime(2026, 12, 1, tzinfo=UTC))


# ---------------------------------------------------------------------------
# Scan kind to gate, shared by the triggers
# ---------------------------------------------------------------------------


def test_scan_kind_mapping(m: ModuleType) -> None:
    assert m._CHECK_TYPE_BY_SCAN_KIND == CHECK_TYPE_BY_SCAN_KIND
    assert set(CHECK_TYPE_BY_SCAN_KIND) == set(SCAN_KIND_VALUES)
    whens = dict(re.findall(r"WHEN '([a-z_]+)' THEN '([a-z_]+)'", m._SCAN_KIND_FUNCTION))
    assert whens == CHECK_TYPE_BY_SCAN_KIND
    assert set(CHECK_TYPE_BY_SCAN_KIND.values()) == set(vocab.PACKAGE_CHECK_TYPES)


def test_the_accessor_reads_the_same_mapping_as_the_triggers() -> None:
    """The accessor's reads take the gate from an inline ``CASE`` rather than
    the SQL function (which cannot be inlined); the ``CASE`` is built from the
    mapping the function is checked against above. The live comparison is in
    ``tests/integration/test_sca_verdict_accessor.py``."""
    from sqlalchemy import literal_column
    from sqlalchemy.dialects import postgresql

    from services import sca_verdict

    sql = str(
        sca_verdict.scan_gate(literal_column("k")).compile(
            dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}
        )
    )
    whens = dict(re.findall(r"WHEN \(CAST\(k AS TEXT\) = '([a-z_]+)'\) THEN '([a-z_]+)'", sql))
    assert whens == CHECK_TYPE_BY_SCAN_KIND
    assert "ELSE" not in sql


# ---------------------------------------------------------------------------
# The write ban function names the moved columns (plan 4.3)
# ---------------------------------------------------------------------------


def test_moved_columns_are_the_verdict_assignment_ticket_and_first_detection(
    m: ModuleType,
) -> None:
    """0110 named the columns that move; 0117 dropped the same set, which the
    accessor still reads under those names (hardening rule 2)."""
    from services.sca_verdict import (
        ASSIGNMENT_COLUMNS,
        MOVED_SNAPSHOT_COLUMNS,
        TICKET_CHECK_COLUMNS,
        VERDICT_COLUMNS,
    )

    expected = {*VERDICT_COLUMNS, *ASSIGNMENT_COLUMNS, *TICKET_CHECK_COLUMNS, "first_detected_at"}
    assert set(m._MOVED_SNAPSHOT_COLUMNS) == expected == set(MOVED_SNAPSHOT_COLUMNS)
    assert len(m._MOVED_SNAPSHOT_COLUMNS) == len(expected)
    assert "analysis_response" not in expected
    assert not expected & set(VulnerabilityFinding.__table__.columns.keys())


def test_the_write_ban_function_checks_each_moved_column(m: ModuleType) -> None:
    body = m._CUTOVER_WRITE_BAN_FUNCTION
    compared = set(re.findall(r"NEW\.(\w+) IS NOT DISTINCT FROM OLD\.(\w+)", body))
    assert all(a == b for a, b in compared)
    assert {a for a, _ in compared} == {*m._MOVED_SNAPSHOT_COLUMNS, "scan_id"}
    insert_branch = body.split("ELSIF", 1)[1].split("THEN", 1)[0]
    defaults = set(re.findall(r"NEW\.(\w+) IS NULL", insert_branch))
    assert defaults | {"status"} == set(m._MOVED_SNAPSHOT_COLUMNS)
    assert "NEW.status = 'new'" in insert_branch
    assert "analysis_response" not in body


def test_the_write_ban_function_is_not_attached(m: ModuleType) -> None:
    """2b-12 attaches it; 0110 only creates it."""
    assert "CREATE TRIGGER" not in m._CUTOVER_WRITE_BAN_FUNCTION
    assert "vulnerability_findings_refuse_cutover_verdict_write" not in "".join(
        getattr(m, name)
        for name in dir(m)
        if name.startswith("_") and not name.startswith("__")
        if name != "_CUTOVER_WRITE_BAN_FUNCTION"
        if isinstance(getattr(m, name), str)
    )


# ---------------------------------------------------------------------------
# Migration shape
# ---------------------------------------------------------------------------


def test_every_executed_statement_is_a_literal() -> None:
    """The SAST gate refuses formatted SQL in migrations. Every ``op.execute``
    argument is a string constant or a module name bound to one (or a loop
    variable over a tuple of them)."""
    tree = ast.parse(_PATH.read_text(encoding="utf-8"))
    literal_names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            value = node.value
            if isinstance(target, ast.Name) and (
                (isinstance(value, ast.Constant) and isinstance(value.value, str))
                or (
                    isinstance(value, ast.Tuple)
                    and all(
                        isinstance(e, ast.Constant) and isinstance(e.value, str)
                        for e in value.elts
                    )
                )
            ):
                literal_names.add(target.id)
    loop_vars = {
        node.target.id
        for node in ast.walk(tree)
        if isinstance(node, ast.For)
        and isinstance(node.target, ast.Name)
        and isinstance(node.iter, ast.Name)
        and node.iter.id in literal_names
    }
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "execute"
    ]
    assert len(calls) >= 15
    for call in calls:
        [arg] = call.args
        ok = (isinstance(arg, ast.Constant) and isinstance(arg.value, str)) or (
            isinstance(arg, ast.Name) and arg.id in literal_names | loop_vars
        )
        assert ok, ast.unparse(arg)


def test_downgrade_is_refused(m: ModuleType) -> None:
    with pytest.raises(NotImplementedError):
        m.downgrade()


def test_revision_chain(m: ModuleType) -> None:
    assert (m.revision, m.down_revision) == ("0110", "0109")
