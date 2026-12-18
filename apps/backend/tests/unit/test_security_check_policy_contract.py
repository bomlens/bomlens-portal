# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``security_check_policies`` (stage 4-04): one vocabulary in four places.

Hardening rule 2. The CHECK literals frozen in migration 0121, the model's
CHECKs, the tuples in ``models.security_check_vocab`` and the strictness
orders in ``services.policy_strictness`` must list the same values, and the
vocabulary tuples must be in the strictness order (loosest first), since the
resolver folds by that order. The live-database half is
``tests/integration/test_security_check_policies.py``.

Also here: the built-in defaults and the commit-status caps cover every gate,
and no existing gate path imports the resolver before unit 4-08.
"""

from __future__ import annotations

import ast
import dataclasses
import importlib.util
import re
from pathlib import Path
from types import ModuleType

import pytest
import sqlalchemy as sa

from core.audit import is_audited_table
from models import Base, SecurityCheckPolicy
from models import security_check_vocab as vocab
from services import policy_strictness as ps
from services import security_check_policy as scp

BACKEND = Path(__file__).resolve().parents[2]
_MIGRATION_PATH = BACKEND / "alembic" / "versions" / "0121_security_check_policies.py"

#: Constraint name -> (column, vocabulary tuple).
EXPECTED: dict[str, tuple[str, tuple[str, ...]]] = {
    "ck_security_check_policies_check_type": ("check_type", vocab.CHECK_TYPE_VALUES),
    "ck_security_check_policies_block_severity": (
        "block_severity",
        vocab.CHECK_POLICY_BLOCK_SEVERITY_VALUES,
    ),
    "ck_security_check_policies_enforcement_mode": (
        "enforcement_mode",
        vocab.CHECK_POLICY_ENFORCEMENT_MODE_VALUES,
    ),
    "ck_security_check_policies_missing_run_mode": (
        "missing_run_mode",
        vocab.CHECK_POLICY_MISSING_RUN_MODE_VALUES,
    ),
}

NON_POLICY_COLUMNS = frozenset(
    {"id", "organization_id", "group_id", "check_type", "created_by_user_id"}
    | {"created_at", "updated_at"}
)


@pytest.fixture(scope="module")
def migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_policies_0121", _MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_vocab_check_is_paired(migration: ModuleType) -> None:
    assert set(migration._VOCAB_CHECKS) == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_migration_literals_equal_the_module(migration: ModuleType, name: str) -> None:
    assert migration._VOCAB_CHECKS[name] == EXPECTED[name][1]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_model_check_lists_the_module_values(name: str) -> None:
    checks = {
        c.name: str(c.sqltext)
        for c in Base.metadata.tables["security_check_policies"].constraints
        if isinstance(c, sa.CheckConstraint)
    }
    assert set(re.findall(r"'([^']*)'", checks[name])) == set(EXPECTED[name][1])


@pytest.mark.parametrize("name", sorted(n for n in EXPECTED if "check_type" not in n))
def test_vocabulary_is_the_strictness_order(name: str) -> None:
    """Same values, same order (loosest first): the CHECK admits exactly what
    ``stricter`` can rank, and nothing ``stricter`` would refuse."""
    column, values = EXPECTED[name]
    order = ps.STRICTNESS[column]
    assert isinstance(order, ps.RankedOrder)
    assert order.loosest_first == values


def test_policy_columns_are_the_strictness_fields() -> None:
    columns = {attr.key for attr in sa.inspect(SecurityCheckPolicy).column_attrs}
    assert NON_POLICY_COLUMNS <= columns, "a non-policy column was renamed or dropped"
    assert columns - NON_POLICY_COLUMNS == ps.SECURITY_CHECK_POLICY_FIELDS
    assert set(scp.CHECK_POLICY_FIELDS) == ps.SECURITY_CHECK_POLICY_FIELDS


def test_resolved_policy_carries_every_field() -> None:
    names = {f.name for f in dataclasses.fields(scp.ResolvedCheckPolicy)}
    assert ps.SECURITY_CHECK_POLICY_FIELDS <= names
    assert {f.name for f in dataclasses.fields(scp.CheckPolicyValues)} == set(
        scp.CHECK_POLICY_FIELDS
    )


def test_policy_writes_will_be_audited() -> None:
    assert is_audited_table("security_check_policies")


# ---------------------------------------------------------------------------
# Defaults and caps
# ---------------------------------------------------------------------------


def test_every_gate_has_built_in_defaults_in_its_domain() -> None:
    assert set(scp.BUILT_IN_DEFAULTS) == set(vocab.CHECK_TYPE_VALUES)
    for defaults in scp.BUILT_IN_DEFAULTS.values():
        for name in scp.CHECK_POLICY_FIELDS:
            assert getattr(defaults, name) in EXPECTED[f"ck_security_check_policies_{name}"][1]


def test_sca_defaults_to_todays_gate_and_others_observe() -> None:
    """D4-12: SCA blocks at critical, as ``evaluate_gate`` does; every other
    gate observes. The integration golden test ties critical to the gate."""
    assert scp.BUILT_IN_DEFAULTS["sca"] == scp.CheckPolicyValues("critical", "block", "failed")
    for check_type in vocab.CHECK_TYPE_VALUES:
        if check_type != "sca":
            assert scp.BUILT_IN_DEFAULTS[check_type].enforcement_mode == "observe"


def test_every_gate_but_sca_is_observe_only_on_commit_statuses() -> None:
    """D4-3 for container and DAST, revision 1 D4-1 for the upload gates."""
    assert set(scp.COMMIT_STATUS_OBSERVE_ONLY) == set(vocab.CHECK_TYPE_VALUES) - {"sca"}
    assert scp.COMMIT_STATUS_OBSERVE_ONLY["container"] == "image_not_bound_to_commit"
    assert scp.COMMIT_STATUS_OBSERVE_ONLY["dast"] == "not_run_per_commit"
    for upload_gate in ("sast", "secret_detection", "iac"):
        assert scp.COMMIT_STATUS_OBSERVE_ONLY[upload_gate] == "no_protected_verdict_key"


# ---------------------------------------------------------------------------
# Nothing calls the resolver yet (release rule: behaviour-neutral)
# ---------------------------------------------------------------------------

#: Modules allowed to import the resolver. Unit 4-08 adds the gate
#: evaluation module here when it wires the resolver in.
ALLOWED_IMPORTERS: frozenset[str] = frozenset()

_SKIP_DIRS = {"tests", "alembic", ".venv", "venv", "node_modules", "__pycache__"}


def _imports_resolver(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(a.name == "services.security_check_policy" for a in node.names):
                return True
        elif isinstance(node, ast.ImportFrom):
            if node.module == "services.security_check_policy":
                return True
            if node.module == "services" and any(
                a.name == "security_check_policy" for a in node.names
            ):
                return True
    return False


def test_no_existing_path_imports_the_resolver() -> None:
    importers: list[str] = []
    scanned = 0
    for path in BACKEND.rglob("*.py"):
        rel = path.relative_to(BACKEND)
        if rel.parts[0] in _SKIP_DIRS or any(p in _SKIP_DIRS for p in rel.parts):
            continue
        scanned += 1
        if _imports_resolver(ast.parse(path.read_text(encoding="utf-8"))):
            importers.append(rel.as_posix())
    assert scanned > 200, f"scanned only {scanned} modules; the walk is broken"
    assert set(importers) <= ALLOWED_IMPORTERS, importers


def test_the_guard_sees_each_import_shape() -> None:
    for source in (
        "import services.security_check_policy",
        "from services.security_check_policy import resolve_check_policy",
        "from services import security_check_policy",
    ):
        assert _imports_resolver(ast.parse(source)), source
    assert not _imports_resolver(ast.parse("from services import policy_strictness"))
