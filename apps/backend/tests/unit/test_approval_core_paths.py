# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every two-person decide path goes through :mod:`services.approval_core` (unit 4-01).

Why this file exists
--------------------
The rules a two-person approval keeps (the decider is not the requester, the
request row is locked, a decided request is not decided again, a request
without its requester is refused, the decider is authorized on the group the
subject is in now) were written out separately in each path. A copy that
drifts, or a new path that forgets one, is a control that looks present and
is not. The rules now live in one module and this test holds each path to the
ones it calls:

* :data:`DECIDE_PATHS` names each function that decides, or checks the
  decider of, a two-person request, and the core rules it must reach. A call
  counts when the function makes it or a function of the same module it
  calls makes it (``decide_approval`` reaches ``decider_role`` through
  ``_decider_role``).
* Any function anywhere in ``apps/backend`` except ``tests/`` and
  ``alembic/`` that records who decided (sets ``decided_by_user_id``,
  ``approved_by_user_id`` or ``approver_user_id``: by attribute,
  ``setattr``, a dict key, a ``dict(...)`` or ``update().values()`` keyword,
  a keyword of an ORM model's constructor, or SQL handed to ``text()`` or
  ``exec_driver_sql()`` that inserts or updates one) must be a listed decide
  path, be reached from one (:data:`DECIDED_UNDER`), or be listed in
  :data:`ONE_PERSON` with the reason it is not a two-person decision. A new
  two-person path is not missed by being new.
* Every table that looks like a request someone decides (a
  ``requested_by_user_id`` column, a decider column, or a state column whose
  values include ``'pending'``) names the function that decides it
  (:data:`TABLE_DECIDERS`, a key of the three lists above) or why nothing
  does (:data:`NOT_DECIDED`). A new request table is not missed either.
* The core imports nothing about any subject, so a change request (unit 4-03)
  can use it as it is.

Found on the syntax tree, not by text: a comment or a docstring naming a
rule is not a call.

What this guard does not prove
------------------------------
It proves that each path calls each rule, not the order of the calls nor
what is passed to them. ``refuse_self_decision(actor.id, [], ...)`` or a
self check placed after the write would pass here. Order and arguments are
held by behaviour tests: permission before state in
``tests/integration/test_existence_hide_state_matrix.py`` and
``test_finding_approvals_api.py::test_the_wrong_person_hears_so_before_the_state``;
the requester refused in ``test_transition_approvals_api.py``,
``test_sca_verdict_approvals.py`` and ``test_user_anonymisation_api.py``
(requester and subject, decided once, approve against cancel, busy); the
lock and the fresh read alone in ``test_approval_core_db.py``; the moved
group in the ``*_move_*`` tests of the queue and SCA files. The unit 4-01
mutation run recorded which of these fail when each rule is removed.

Where the paths differ on purpose
---------------------------------
Unit 4-01 moved the rules without changing what any path answers. The paths
did not keep the same rules before, and still do not:

* The anonymisation approval (``user_anonymisation_service.approve``) has no
  group to authorize against (the route requires a super admin), checks the
  window before the deciders, and answers the requester or the subject
  deciding with 409, where the queue answers 403. Its requester cannot vanish
  (``ON DELETE RESTRICT``). It and its cancellation lock the request row
  with a bounded wait (503 ``request_busy`` when it runs out).
* The queue checks the requester on the unlocked row before the lock and
  does not check it again under the lock; the row's requester can only
  become NULL meanwhile, which the locked check refuses.
* An exception request is also refused when the exception's own requester
  decides (``_ExceptionSubject.check_decider``, read again under the lock),
  and an exception whose expiry date has passed is not approved but may be
  rejected. That date is the exception's, inclusive, not the request's.
* A hold release excludes more people (the baseline key's designator and
  maker, the target's retirer: ``security_finding_holds.release_refusal``);
  those are the hold's rules and stay with it.
* ``transition_approval_service.assert_may_decide`` logs the refusal; the
  queue's ``_decider_role`` does not. Its only caller is the deciding branch
  of ``_reauthorise``, which no route reaches since stage 2b.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path

import sqlalchemy as sa

BACKEND = Path(__file__).resolve().parents[2]
CORE_MODULE = "approval_core"
#: Top-level directories of ``apps/backend`` the scan skips.
SKIPPED_DIRS = frozenset({"tests", "alembic"})

#: Who-decided columns: writing one records a decision.
DECIDER_COLUMNS = frozenset({"decided_by_user_id", "approved_by_user_id", "approver_user_id"})
#: Column names that look like a decider, for the table inventory: the three
#: above and the shapes a new table would likely use.
DECIDER_COLUMN_SHAPE = re.compile(
    r"^(decided|approved|approver|rejected|reviewed|reviewer|decider)(_by)?_user_id$"
)
#: SQL calls whose string argument the scan reads.
SQL_CALLS = frozenset({"text", "exec_driver_sql"})
_SQL_WRITE = re.compile(r"\b(update|insert)\b", re.IGNORECASE)

#: ``module::function`` (``Class.method`` for a method) -> the core rules it
#: must reach. Held both ways: a listed function that is gone fails too.
DECIDE_PATHS: dict[str, frozenset[str]] = {
    # The approval queue: finding status, hold release and exception
    # requests, SCA findings included (stage 2b).
    "services/finding_approval_service.py::decide_approval": frozenset(
        {
            "decider_role",
            "refuse_self_decision",
            "lock_request",
            "refuse_unless_pending",
            "refuse_vanished_requester",
            "reauthorise_if_moved",
        }
    ),
    "services/finding_approval_service.py::_ExceptionSubject.check_decider": frozenset(
        {"refuse_self_decision"}
    ),
    "services/finding_approval_service.py::_ExceptionSubject.check_approvable": frozenset(
        {"refuse_vanished_requester"}
    ),
    # The SCA entry's decider check and its re-check under the pair's lock.
    "services/transition_approval_service.py::assert_may_decide": frozenset({"decider_role"}),
    "services/transition_approval_service.py::_reauthorise": frozenset({"reauthorise_if_moved"}),
    # Anonymisation of a user (ER32): the requester and the subject excluded.
    "services/user_anonymisation_service.py::approve": frozenset(
        {
            "lock_request",
            "is_lock_busy",
            "refuse_unless_pending",
            "has_expired",
            "refuse_self_decision",
        }
    ),
    # Cancelling takes the same row lock, so it cannot race an approval.
    "services/user_anonymisation_service.py::cancel": frozenset({"lock_request", "is_lock_busy"}),
    # Policy change requests (unit 4-03): every rule, the expiry included,
    # and the group read again under the lock for a target that moved.
    "services/change_request_service.py::decide_request": frozenset(
        {
            "decider_role",
            "refuse_self_decision",
            "lock_request",
            "refuse_unless_pending",
            "refuse_vanished_requester",
            "reauthorise_if_moved",
            "has_expired",
            "is_lock_busy",
        }
    ),
    # The requester's withdrawal takes the same lock, so it cannot race a
    # decision into a request that is both cancelled and applied, and checks
    # again where the target is when it moved.
    "services/change_request_service.py::cancel_request": frozenset(
        {
            "lock_request",
            "refuse_unless_pending",
            "has_expired",
            "is_lock_busy",
            "reauthorise_if_moved",
        }
    ),
}

#: Functions that record a decision and are reached only from a listed
#: decide path, after its checks.
DECIDED_UNDER: dict[str, str] = {
    # Approving an exception stamps its approver; called by decide_approval
    # on the locked request.
    "services/finding_approval_service.py::_ExceptionSubject.apply": (
        "services/finding_approval_service.py::decide_approval"
    ),
}

#: Writers that are not a two-person decision, and why.
ONE_PERSON: dict[str, str] = {
    "services/source_match_decisions.py::save_decisions": (
        "source match decision: a developer's word about an item of a review, "
        "which changes nothing until a bundle of them is confirmed"
    ),
    "services/component_approval_service.py::transition_approval": (
        "component approval: a team admin disposes a license review"
    ),
    "services/component_intake_service.py::transition_request": (
        "intake request: a team admin answers a request to use a package"
    ),
    "services/organization_verdict_service.py::transition_verdict": (
        "organization ruling: a deployment administrator decides"
    ),
    "services/component_approval_service.py::apply_intake_decisions": (
        "carries an intake request's answer onto a scan's approval; records no decider"
    ),
    "scripts/anonymise_user.py::_record_erasure": (
        "the operator command copies who approved into its audit row; decides nothing"
    ),
    "services/user_data_inventory.py::<module>": (
        "lists column names and what anonymising a user does with each; writes nothing"
    ),
    "scripts/seed_demo.py::_seed_verify_baseline": (
        "demo seed: writes an already decided component approval for the screens"
    ),
    "services/security_finding_holds.py::_close": (
        "closes a hold: the direct release or dismissal (one person, with the hold's "
        "own exclusions), or the release of an approved request decide_approval checked"
    ),
}

#: Tables that look like a request, and the function that decides each (a
#: key of DECIDE_PATHS, DECIDED_UNDER or ONE_PERSON).
TABLE_DECIDERS: dict[str, str] = {
    "source_match_decisions": "services/source_match_decisions.py::save_decisions",
    "transition_approvals": "services/finding_approval_service.py::decide_approval",
    "change_requests": "services/change_request_service.py::decide_request",
    "finding_exceptions": "services/finding_approval_service.py::_ExceptionSubject.apply",
    "security_finding_holds": "services/security_finding_holds.py::_close",
    "user_anonymisation_requests": "services/user_anonymisation_service.py::approve",
    "component_approvals": "services/component_approval_service.py::transition_approval",
    "component_intake_requests": "services/component_intake_service.py::transition_request",
    "organization_component_verdicts": (
        "services/organization_verdict_service.py::transition_verdict"
    ),
}

#: Tables that match the shape and are not a request anybody decides.
NOT_DECIDED: dict[str, str] = {
    "source_match_bundles": (
        "nothing makes one yet; the approval of one is a change request, "
        "which decide_request decides"
    ),
    "scans": "requested_by_user_id is who started the scan; nothing approves a scan",
    "security_check_judgment_states": (
        "'pending' is a pair's SCA cutover state (sca_verdict_left_state), not a request"
    ),
    "security_check_policies": (
        "'pending' is a missing_run_mode value (what a gate reports without its run), "
        "not a request; policy changes are decided through change requests (4-03)"
    ),
    "gate_verdicts": (
        "'pending' is a gate verdict and a commit status state (4-10), not a request; "
        "the portal decides a verdict from the gates, nobody approves it"
    ),
}

#: What the core may import: nothing about any subject.
CORE_IMPORTS_ALLOWED = frozenset(
    {
        "__future__",
        "collections.abc",
        "datetime",
        "typing",
        "uuid",
        "sqlalchemy",
        "sqlalchemy.exc",
        "sqlalchemy.ext.asyncio",
        "core.security",
        "services.group_role",
        "services.security_check_access",
    }
)


def _functions(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    """Module-level functions and methods of module-level classes, by qualname."""
    out: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            out[node.name] = node
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                    out[f"{node.name}.{item.name}"] = item
    return out


def _direct_core_calls(fn: ast.AST) -> set[str]:
    """``approval_core.<rule>(...)`` calls in the function, nested ones included."""
    found: set[str] = set()
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == CORE_MODULE
        ):
            found.add(node.func.attr)
    return found


def _local_callees(fn: ast.AST, names: set[str]) -> set[str]:
    """Same-module functions the function calls by name."""
    return {
        node.func.id
        for node in ast.walk(fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in names
    }


def core_rules_reached(tree: ast.Module, qualname: str) -> set[str]:
    """The core rules ``qualname`` calls, itself or through the module's own functions."""
    functions = _functions(tree)
    top_level = {name for name in functions if "." not in name}
    seen: set[str] = set()
    rules: set[str] = set()
    pending = [qualname]
    while pending:
        name = pending.pop()
        if name in seen or name not in functions:
            continue
        seen.add(name)
        rules |= _direct_core_calls(functions[name])
        pending.extend(_local_callees(functions[name], top_level))
    return rules


def _model_names() -> frozenset[str]:
    """Class names of every ORM model."""
    import models

    return frozenset(m.class_.__name__ for m in models.Base.registry.mappers)


def _called_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _sql_sets_decider(call: ast.Call) -> bool:
    for arg in call.args:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            sql = arg.value
            if _SQL_WRITE.search(sql) and any(
                re.search(rf"\b{column}\b", sql) for column in DECIDER_COLUMNS
            ):
                return True
    return False


def _writes_decider(fn: ast.AST, model_names: frozenset[str] = frozenset()) -> bool:
    for node in ast.walk(fn):
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, ast.AugAssign | ast.AnnAssign):
            targets = [node.target]
        if any(isinstance(t, ast.Attribute) and t.attr in DECIDER_COLUMNS for t in targets):
            return True
        if isinstance(node, ast.Call):
            # ``update(...).values(decided_by_user_id=...)``. Other calls with
            # the keyword build read models (responses), which decide nothing.
            called = _called_name(node.func)
            keyword = any(kw.arg in DECIDER_COLUMNS for kw in node.keywords)
            if keyword and (
                (isinstance(node.func, ast.Attribute) and called == "values")
                or (isinstance(node.func, ast.Name) and called == "dict")
                or called in model_names
            ):
                return True
            if called in SQL_CALLS and _sql_sets_decider(node):
                return True
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "setattr"
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value in DECIDER_COLUMNS
            ):
                return True
        if isinstance(node, ast.Dict) and any(
            isinstance(k, ast.Constant) and k.value in DECIDER_COLUMNS for k in node.keys
        ):
            return True
    return False


def _modules(root: Path) -> Iterator[tuple[str, ast.Module]]:
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root).parts
        if parts[0] in SKIPPED_DIRS or any(p.startswith(".") for p in parts):
            continue
        yield path.relative_to(root).as_posix(), ast.parse(path.read_text(encoding="utf-8"))


def _module_level(tree: ast.Module) -> ast.Module:
    """The module's statements outside any function or class."""
    body = [
        node
        for node in tree.body
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
    ]
    return ast.Module(body=body, type_ignores=[])


def decider_writers(root: Path = BACKEND, model_names: frozenset[str] | None = None) -> set[str]:
    """Every function (or module body, ``<module>``) that records who decided something."""
    names = _model_names() if model_names is None else model_names
    found: set[str] = set()
    for rel, tree in _modules(root):
        units: dict[str, ast.AST] = dict(_functions(tree))
        units["<module>"] = _module_level(tree)
        for qualname, fn in units.items():
            if _writes_decider(fn, names):
                found.add(f"{rel}::{qualname}")
    return found


def _looks_like_a_request(table: sa.Table) -> bool:
    for column in table.columns:
        if column.name == "requested_by_user_id" or DECIDER_COLUMN_SHAPE.match(column.name):
            return True
        if isinstance(column.type, sa.Enum) and "pending" in (column.type.enums or ()):
            return True
        default = getattr(column.server_default, "arg", None)
        if default is not None and "'pending'" in str(getattr(default, "text", default)):
            return True
    return any(
        isinstance(c, sa.CheckConstraint) and "'pending'" in str(c.sqltext)
        for c in table.constraints
    )


def request_like_tables(metadata: sa.MetaData | None = None) -> set[str]:
    """Every table that looks like a request somebody decides."""
    if metadata is None:
        import models

        metadata = models.Base.metadata
    return {t.name for t in metadata.tables.values() if _looks_like_a_request(t)}


def _parse(key: str) -> tuple[ast.Module, str]:
    rel, qualname = key.split("::")
    return ast.parse((BACKEND / rel).read_text(encoding="utf-8")), qualname


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------


def test_every_decide_path_reaches_its_core_rules() -> None:
    missing: dict[str, list[str]] = {}
    for key, required in DECIDE_PATHS.items():
        tree, qualname = _parse(key)
        assert qualname in _functions(tree), f"{key} no longer exists; update DECIDE_PATHS"
        lacking = required - core_rules_reached(tree, qualname)
        if lacking:
            missing[key] = sorted(lacking)
    assert not missing, f"decide paths that no longer call approval_core rules: {missing}"


def test_every_function_that_records_a_decider_is_accounted_for() -> None:
    known = set(DECIDE_PATHS) | set(DECIDED_UNDER) | set(ONE_PERSON)
    writers = decider_writers()
    unaccounted = writers - known
    assert not unaccounted, (
        "these functions record who decided something but are not listed: "
        f"{sorted(unaccounted)}. A two-person decision goes through approval_core "
        "and joins DECIDE_PATHS; a one-person workflow joins ONE_PERSON with its reason."
    )
    # Both ways: a listed writer that stopped writing leaves the list.
    stale = (set(DECIDED_UNDER) | set(ONE_PERSON)) - writers
    assert not stale, f"listed but no longer recording a decider: {sorted(stale)}"


def test_every_request_table_names_its_decider() -> None:
    tables = request_like_tables()
    unlisted = tables - set(TABLE_DECIDERS) - set(NOT_DECIDED)
    assert not unlisted, (
        f"tables that look like a request but name no decider: {sorted(unlisted)}. "
        "Add the function that decides it to TABLE_DECIDERS (and DECIDE_PATHS or "
        "ONE_PERSON), or the reason nothing does to NOT_DECIDED."
    )
    stale = (set(TABLE_DECIDERS) | set(NOT_DECIDED)) - tables
    assert not stale, f"listed but no longer shaped like a request: {sorted(stale)}"
    known = set(DECIDE_PATHS) | set(DECIDED_UNDER) | set(ONE_PERSON)
    wrong = {table: key for table, key in TABLE_DECIDERS.items() if key not in known}
    assert not wrong, f"deciders not in DECIDE_PATHS, DECIDED_UNDER or ONE_PERSON: {wrong}"


def test_what_is_decided_under_a_path_is_reached_from_it() -> None:
    for writer, path in DECIDED_UNDER.items():
        assert path in DECIDE_PATHS, path
        _tree, qualname = _parse(writer)
        method = qualname.split(".")[-1]
        tree, decide = _parse(path)
        calls = {
            node.func.attr
            for node in ast.walk(_functions(tree)[decide])
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        }
        assert method in calls, f"{path} does not call .{method}(), so {writer} is not under it"


def test_the_core_knows_nothing_about_any_subject() -> None:
    tree = ast.parse((BACKEND / "services" / f"{CORE_MODULE}.py").read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
        elif isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
    assert imported <= CORE_IMPORTS_ALLOWED, sorted(imported - CORE_IMPORTS_ALLOWED)


# ---------------------------------------------------------------------------
# The guard sees what it is for
# ---------------------------------------------------------------------------

_SAMPLE = '''
from services import approval_core

async def _role(session, actor, group):
    return await approval_core.decider_role(session, actor, group, refuse=None)

async def decide(session, actor, row):
    """approval_core.refuse_self_decision in a docstring is not a call."""
    await _role(session, actor, row.group_id)
    # approval_core.lock_request(...) in a comment is not a call either.
    row.decided_by_user_id = actor.id

class Kind:
    def apply(self, row, actor):
        setattr(row, "approver_user_id", actor.id)

def stamp(stmt, actor):
    return stmt.values(approved_by_user_id=actor.id)

def response(actor):
    return Read(approved_by_user_id=actor.id)

def keyed(actor):
    return {"decided_by_user_id": actor.id}

def built(actor):
    return Approval(decided_by_user_id=actor.id)

def through_dict(actor):
    return dict(approver_user_id=actor.id)

def raw(session, actor):
    session.execute(text("UPDATE approvals SET approved_by_user_id = :a"), {"a": actor.id})

def raw_read(session):
    return session.execute(text("SELECT approved_by_user_id FROM approvals"))

def unrelated(row):
    row.decided_at = None

STAMPED = Approval(decided_by_user_id=None)
'''


def test_the_guard_follows_local_calls_and_ignores_text(tmp_path: Path) -> None:
    tree = ast.parse(_SAMPLE)
    assert core_rules_reached(tree, "decide") == {"decider_role"}


def test_the_guard_sees_each_way_of_recording_a_decider(tmp_path: Path) -> None:
    for directory in ("services", "scripts", "tests", "alembic"):
        (tmp_path / directory).mkdir()
        (tmp_path / directory / "sample.py").write_text(_SAMPLE, encoding="utf-8")
    found = decider_writers(tmp_path, model_names=frozenset({"Approval"}))
    expected = {
        "decide",
        "Kind.apply",
        "stamp",
        "keyed",
        "built",
        "through_dict",
        "raw",
        "<module>",
    }
    # Every directory but tests/ and alembic/, and nothing else in them.
    assert found == {f"{d}/sample.py::{name}" for d in ("services", "scripts") for name in expected}


def test_the_inventory_sees_each_shape_of_a_request_table() -> None:
    metadata = sa.MetaData()
    uid = sa.Uuid()
    sa.Table("asked", metadata, sa.Column("requested_by_user_id", uid))
    sa.Table("decided", metadata, sa.Column("reviewed_by_user_id", uid))
    sa.Table("enum_state", metadata, sa.Column("state", sa.Enum("pending", "done", name="s")))
    sa.Table(
        "checked_state",
        metadata,
        sa.Column("state", sa.String()),
        sa.CheckConstraint("state IN ('pending', 'done')"),
    )
    sa.Table(
        "defaulted_state",
        metadata,
        sa.Column("state", sa.String(), server_default=sa.text("'pending'")),
    )
    sa.Table(
        "plain",
        metadata,
        sa.Column("created_by_user_id", uid),
        sa.Column("state", sa.String(), server_default="pending_review"),
        sa.CheckConstraint("state IN ('pending_review', 'done')"),
    )
    assert request_like_tables(metadata) == {
        "asked",
        "decided",
        "enum_state",
        "checked_state",
        "defaulted_state",
    }
