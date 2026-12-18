# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Writes to ``services`` and ``service_projects`` go through ORM instances.

The audit trail of a service, and the flagged history of its exposure and
environment (D3-9), come from the ORM flush listener (``core.audit``). A Core
``insert``, ``update`` or ``delete`` statement, or SQL text, skips the
listener: the change happens and nobody can see who made it. Unit 3-05 writes
with ``session.add``, attribute assignment and ``session.delete``; this test
fails when application code outside the migrations gains a statement-level
write to either table.

The detector reads the syntax tree, and is shown to find every shape it looks
for and to leave ORM writes and reads alone (rule 7).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
MODELS = {"Service", "ServiceProject"}
TABLES = {"services", "service_projects"}
VERBS = {"insert", "update", "delete"}
SKIPPED_DIRS = {"tests", "alembic", ".venv", "node_modules", "__pycache__"}
_SQL = re.compile(
    r"\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?)\s+(?:ONLY\s+)?"
    r"(?:public\.)?\"?(services|service_projects)\b",
    re.IGNORECASE,
)


def _aliases(tree: ast.Module) -> tuple[set[str], set[str]]:
    """The names a module uses for the two models and for the three verbs.

    ``from models.service import Service as S`` makes ``S`` a model name,
    ``from sqlalchemy import update as sa_update`` makes ``sa_update`` a verb,
    and a plain assignment ``S = Service`` carries a model name along.
    """
    models, verbs = set(MODELS), set(VERBS)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name in MODELS:
                    models.add(alias.asname or alias.name)
                if alias.name in VERBS and (node.module or "").startswith("sqlalchemy"):
                    verbs.add(alias.asname or alias.name)
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and _names_target(node.value, models):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id not in models:
                        models.add(target.id)
                        changed = True
    return models, verbs


def _names_target(node: ast.expr, models: set[str]) -> bool:
    """A model name, ``models.Service``, ``Service.__table__`` or ``table("services")``."""
    if isinstance(node, ast.Name):
        return node.id in models
    if isinstance(node, ast.Attribute):
        if node.attr in models:
            return True
        if node.attr == "__table__":
            return _names_target(node.value, models)
        return False
    if isinstance(node, ast.Call) and node.args:
        first = node.args[0]
        return isinstance(first, ast.Constant) and first.value in TABLES
    if isinstance(node, ast.Constant):
        return node.value in TABLES
    return False


def _chain_names_target(node: ast.expr, models: set[str]) -> bool:
    """A method chain whose root is a target table or a query over a target model."""
    while True:
        if isinstance(node, ast.Attribute):
            if node.attr == "__table__" and _names_target(node.value, models):
                return True
            node = node.value
        elif isinstance(node, ast.Call):
            if node.args and isinstance(node.args[0], ast.Name | ast.Attribute):
                if _names_target(node.args[0], models):
                    return True
            node = node.func
        else:
            return False


def writes_in(source: str) -> list[int]:
    """Line numbers of statement-level writes to the two tables."""
    tree = ast.parse(source)
    models, verbs = _aliases(tree)
    found: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            verb = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if verb not in verbs:
                continue
            # insert(Service) / sa.delete(ServiceProject) / update(table("services"))
            if node.args and _names_target(node.args[0], models):
                found.append(node.lineno)
            # Service.__table__.insert(), session.query(Service).filter(...).delete()
            elif isinstance(func, ast.Attribute) and _chain_names_target(func.value, models):
                found.append(node.lineno)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _SQL.search(node.value):
                found.append(node.lineno)
    return sorted(set(found))


def application_modules() -> list[Path]:
    return [
        path
        for path in BACKEND.rglob("*.py")
        if not SKIPPED_DIRS & set(path.relative_to(BACKEND).parts)
    ]


def test_the_detector_finds_every_write_shape() -> None:
    sample = """
insert(Service).values(name="x")
sa.update(ServiceProject).where(ServiceProject.id == 1)
delete(models.ServiceProject)
Service.__table__.insert()
ServiceProject.__table__.delete()
update(table("services"))
text("DELETE FROM service_projects WHERE id = :id")
text("update public.services set exposure = 'internal'")
"INSERT INTO services (name) VALUES ('x')"
text("TRUNCATE service_projects")
session.query(Service).filter(Service.id == 1).update({"name": "y"})
session.query(models.ServiceProject).delete()
"""
    assert writes_in(sample) == [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]


def test_the_detector_resolves_aliases() -> None:
    sample = """
from models.service import Service as S, ServiceProject as Link
from sqlalchemy import update as sa_update, delete as remove
import models.service as ms
Alias = Link
update(S).values(name="x")
sa_update(Service)
remove(Link)
insert(ms.Service)
delete(Alias)
S.__table__.insert()
session.query(Alias).delete()
"""
    assert writes_in(sample) == [6, 7, 8, 9, 10, 11, 12]


def test_aliases_of_other_names_are_left_alone() -> None:
    sample = """
from models import Project as S
from sqlalchemy import select as update_like
from mymodule import update as other_update
update(S)
update_like(Service)
other_update(Service)
"""
    assert writes_in(sample) == []


def test_the_detector_leaves_orm_writes_and_reads_alone() -> None:
    sample = """
session.add(Service(name="x"))
service.exposure = "internal"
await session.delete(link)
select(Service).where(Service.id == 1)
insert(Project).values(name="x")
update(Group)
text("SELECT * FROM services")
"the services API updates nothing here"
delete(link_row)
session.query(Project).delete()
session.execute(select(Service)).scalars()
"""
    assert writes_in(sample) == []


def test_the_scan_covers_the_application() -> None:
    names = {path.relative_to(BACKEND).as_posix() for path in application_modules()}
    assert "services/service_catalog.py" in names
    assert "api/v1/services.py" in names
    assert not any(name.startswith(("alembic/", "tests/")) for name in names)


def test_no_statement_level_write_to_services_outside_the_migrations() -> None:
    offenders = {
        path.relative_to(BACKEND).as_posix(): lines
        for path in application_modules()
        if (lines := writes_in(path.read_text(encoding="utf-8")))
    }
    assert offenders == {}, (
        "write services and service_projects through ORM instances so the audit "
        f"listener records them: {offenders}"
    )
