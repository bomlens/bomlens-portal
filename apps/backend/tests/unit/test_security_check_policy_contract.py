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
from collections.abc import Callable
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
#: Unit 4-23 adds ``block_priority`` and its CHECK in its own revision.
_BLOCK_PRIORITY_MIGRATION_PATH = (
    BACKEND / "alembic" / "versions" / "0139_check_policy_block_priority.py"
)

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
    "ck_security_check_policies_block_priority": (
        "block_priority",
        vocab.CHECK_POLICY_BLOCK_PRIORITY_VALUES,
    ),
}

NON_POLICY_COLUMNS = frozenset(
    {"id", "organization_id", "group_id", "check_type", "created_by_user_id"}
    | {"created_at", "updated_at"}
)


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def migration() -> ModuleType:
    """Both revisions' frozen CHECK literals, as one ``_VOCAB_CHECKS``."""
    first = _load("check_policies_0121", _MIGRATION_PATH)
    second = _load("check_policies_0139", _BLOCK_PRIORITY_MIGRATION_PATH)
    assert not set(first._VOCAB_CHECKS) & set(second._VOCAB_CHECKS)
    module = ModuleType("check_policies_vocab")
    module._VOCAB_CHECKS = {**first._VOCAB_CHECKS, **second._VOCAB_CHECKS}  # type: ignore[attr-defined]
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
            value = getattr(defaults, name)
            if name == "block_priority":
                # No built-in priority threshold (unit 4-23).
                assert value is None
                continue
            assert value in EXPECTED[f"ck_security_check_policies_{name}"][1]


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

#: Modules allowed to import the resolver. The policy API (unit 4-05a) reads
#: and judges writes with it; it is not a gate path and changes no verdict.
#: Unit 4-05b adds two more that only judge: whether a not applicable
#: declaration or a baseline key change touches a blocking gate, and which
#: projects a group move or delete would loosen. Neither changes a verdict.
#: Unit 4-08 wires it into the per-gate checks (``services.gate_checks``),
#: which no route exposes until 4-09 and which leaves ``evaluate_gate`` alone.
#: Unit 4-14 reads whether any gate blocks to decide if a pipeline gets a
#: pending status (``services.commit_status_guard``); it judges no gate.
#: The preview of source match decisions compares lists of libraries under the
#: gates' current settings (``services.source_match_effect``) and stores the
#: difference on its own row. It changes no verdict.
ALLOWED_IMPORTERS: frozenset[str] = frozenset(
    {
        "services/check_policy_service.py",
        "services/commit_status_guard.py",
        "services/gate_checks.py",
        "services/policy_loosening_preview.py",
        "services/project_check_changes.py",
        "services/source_match_effect.py",
    }
)

#: Modules allowed to reach the ``SecurityCheckPolicy`` model: the resolver,
#: the package that re-exports it, and the writer of unit 4-05a. A gate path
#: reading the table directly would bypass the fold.
ALLOWED_MODEL_IMPORTERS: frozenset[str] = frozenset(
    {
        "services/security_check_policy.py",
        "services/check_policy_service.py",
        "models/__init__.py",
    }
)

RESOLVER = "services.security_check_policy"
MODEL_MODULE = "models.security_check_policy"
MODEL_NAME = "SecurityCheckPolicy"

_SKIP_DIRS = {"tests", "alembic", ".venv", "venv", "node_modules", "__pycache__"}


def _package_of(rel: str) -> str:
    """The package a module's relative imports resolve against."""
    parts = rel.removesuffix(".py").split("/")
    return ".".join(parts[:-1])


def _referenced(tree: ast.AST, package: str) -> set[str]:
    """Every dotted name an import (absolute or relative) or a string literal
    (``importlib.import_module``, ``__import__``) in ``tree`` refers to."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base_parts = package.split(".") if package else []
                base_parts = base_parts[: len(base_parts) - (node.level - 1)]
                module = ".".join([*base_parts, *([node.module] if node.module else [])])
            else:
                module = node.module or ""
            names.add(module)
            names.update(f"{module}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if re.fullmatch(r"[A-Za-z_][\w.]*", node.value):
                names.add(node.value)
    return names


def _reaches(names: set[str], target: str) -> bool:
    return any(n == target or n.startswith(target + ".") for n in names)


def _imports_resolver(tree: ast.AST, package: str = "") -> bool:
    return _reaches(_referenced(tree, package), RESOLVER)


def _imports_model(tree: ast.AST, package: str = "") -> bool:
    names = _referenced(tree, package)
    return _reaches(names, MODEL_MODULE) or f"models.{MODEL_NAME}" in names


def _scan(check: Callable[[ast.AST, str], bool]) -> tuple[int, list[str]]:
    hits: list[str] = []
    scanned = 0
    for path in BACKEND.rglob("*.py"):
        rel = path.relative_to(BACKEND)
        if any(p in _SKIP_DIRS for p in rel.parts):
            continue
        scanned += 1
        posix = rel.as_posix()
        if check(ast.parse(path.read_text(encoding="utf-8")), _package_of(posix)):
            hits.append(posix)
    return scanned, hits


def test_no_existing_path_imports_the_resolver() -> None:
    scanned, importers = _scan(_imports_resolver)
    assert scanned > 200, f"scanned only {scanned} modules; the walk is broken"
    assert set(importers) <= ALLOWED_IMPORTERS, importers


def test_only_the_resolver_reaches_the_model() -> None:
    scanned, importers = _scan(_imports_model)
    assert scanned > 200, f"scanned only {scanned} modules; the walk is broken"
    assert set(importers) == ALLOWED_MODEL_IMPORTERS, importers


@pytest.mark.parametrize(
    ("source", "package"),
    [
        ("import services.security_check_policy", ""),
        ("from services.security_check_policy import resolve_check_policy", ""),
        ("from services import security_check_policy", ""),
        ("from .security_check_policy import resolve_check_policy", "services"),
        ("from . import security_check_policy", "services"),
        ("from ..services import security_check_policy", "api"),
        ("from ..security_check_policy import fold_check_policy", "services.sub"),
        ("importlib.import_module('services.security_check_policy')", ""),
        ("__import__('services.security_check_policy')", ""),
    ],
)
def test_the_guard_sees_each_resolver_import_shape(source: str, package: str) -> None:
    assert _imports_resolver(ast.parse(source), package), source


@pytest.mark.parametrize(
    ("source", "package"),
    [
        ("from models import SecurityCheckPolicy", ""),
        ("from models.security_check_policy import SecurityCheckPolicy", ""),
        ("import models.security_check_policy", ""),
        ("from .security_check_policy import SecurityCheckPolicy", "models"),
        ("from . import SecurityCheckPolicy", "models"),
        ("from ..models import SecurityCheckPolicy", "services"),
        ("importlib.import_module('models.security_check_policy')", ""),
    ],
)
def test_the_guard_sees_each_model_import_shape(source: str, package: str) -> None:
    assert _imports_model(ast.parse(source), package), source


@pytest.mark.parametrize(
    ("source", "package"),
    [
        ("from services import policy_strictness", ""),
        ("from .policy_strictness import stricter", "services"),
        ("from models import GatePolicy", ""),
        ("x = 'services.security_check_policy is not imported here'", ""),
        ("from .security_check_policy import x", "api"),
    ],
)
def test_the_guard_ignores_other_imports(source: str, package: str) -> None:
    tree = ast.parse(source)
    assert not _imports_resolver(tree, package), source
    assert not _imports_model(tree, package), source


#: Who may import the two 4-05b modules that import the resolver. Each is a
#: way to reach it (an import re-exports every name the module imported), so
#: the resolver's own guard only holds if theirs does too.
GUARDED_RESOLVER_USERS: dict[str, frozenset[str]] = {
    "services.project_check_changes": frozenset(
        {
            "services/security_check_settings_service.py",
            "services/security_check_baseline_service.py",
            "services/change_request_service.py",
            # The project's lock and group for the change requests of a source
            # match; they read no check policy.
            "services/source_match_projects.py",
            "services/source_match_requests.py",
            "services/source_match_confirm.py",
        }
    ),
    "services.policy_loosening_preview": frozenset(
        {
            "services/group_service.py",
            "services/admin_team_service.py",
            # D3-9: the tree helpers to judge whether a group move lowers a
            # project's service tier; it reads no check policy.
            "services/service_link_changes.py",
        }
    ),
}


@pytest.mark.parametrize("module", sorted(GUARDED_RESOLVER_USERS))
def test_only_named_modules_import_a_resolver_user(module: str) -> None:
    def imports(tree: ast.AST, package: str = "") -> bool:
        return _reaches(_referenced(tree, package), module)

    scanned, importers = _scan(imports)
    assert scanned > 200, f"scanned only {scanned} modules; the walk is broken"
    own = module.replace(".", "/") + ".py"
    assert set(importers) - {own} <= GUARDED_RESOLVER_USERS[module], importers


def test_the_project_gate_does_not_export_the_resolved_mode() -> None:
    from services import project_check_changes

    assert "gate_enforcement" not in project_check_changes.__all__
    assert not hasattr(project_check_changes, "gate_enforcement")
