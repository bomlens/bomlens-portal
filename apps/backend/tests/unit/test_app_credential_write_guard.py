# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""No Core statement rewrites ``github_app_credentials`` behind the switch's back.

``post_commit_statuses`` turns off through an ORM ``before_update`` listener
when the key, the app or revocation changes (``models.github_app``, D4-7
revision 1). A Core ``update`` statement or SQL text skips ORM listeners, so
such a write could replace the key and leave a super_admin's permission on
(PR #861 review, item 7). This test fails when application code outside the
migrations gains one.

One statement is allowed by name: key rotation's re-encryption
(``services.key_rotation_service``) rewrites each registered ciphertext
column, ``github_app_credentials.private_key_encrypted`` among them, under a
new storage key. The plaintext key is the same before and after, so the
credential is the same and the permission rightly stays. Its table name is
interpolated from ``core.encrypted_columns``, which the second check pins.

The detector reads the syntax tree, and is shown to find every shape it looks
for (rule 7).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
SKIPPED_DIRS = {"tests", "alembic", ".venv", "node_modules", "__pycache__"}
MODEL = "GitHubAppCredential"
TABLE = "github_app_credentials"
_SQL = re.compile(rf"\bUPDATE\s+(?:ONLY\s+)?(?:public\.)?\"?{TABLE}\b", re.IGNORECASE)
_DYNAMIC_UPDATE = re.compile(r"\bUPDATE\s*$", re.IGNORECASE)

#: Statement-level writes allowed by file, each with its reason above.
ALLOWED = {"services/key_rotation_service.py": "re-encryption keeps the same key"}


def _names_model(node: ast.expr) -> bool:
    if isinstance(node, ast.Name):
        return node.id == MODEL
    if isinstance(node, ast.Attribute):
        if node.attr == MODEL:
            return True
        if node.attr == "__table__":
            return _names_model(node.value)
    if isinstance(node, ast.Call) and node.args:
        first = node.args[0]
        return isinstance(first, ast.Constant) and first.value == TABLE
    return False


def _chain_has_model(node: ast.expr) -> bool:
    while isinstance(node, ast.Attribute | ast.Call):
        if isinstance(node, ast.Call):
            if any(_names_model(arg) for arg in node.args):
                return True
            node = node.func
        else:
            if node.attr == "__table__" and _names_model(node.value):
                return True
            node = node.value
    return False


def writes_in(source: str) -> list[int]:
    """Lines with a Core update of the credential table, or a dynamic UPDATE."""
    tree = ast.parse(source)
    found: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            verb = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if verb != "update":
                continue
            if node.args and _names_model(node.args[0]):
                found.append(node.lineno)
            elif isinstance(func, ast.Attribute) and _chain_has_model(func.value):
                found.append(node.lineno)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _SQL.search(node.value):
                found.append(node.lineno)
        elif isinstance(node, ast.JoinedStr):
            # f"UPDATE {table} ...": the table is chosen at run time.
            for index, part in enumerate(node.values[:-1]):
                if (
                    isinstance(part, ast.Constant)
                    and isinstance(part.value, str)
                    and _DYNAMIC_UPDATE.search(part.value)
                    and isinstance(node.values[index + 1], ast.FormattedValue)
                ):
                    found.append(node.lineno)
    return sorted(set(found))


def test_the_detector_finds_every_update_shape() -> None:
    sample = """
update(GitHubAppCredential).values(app_id="x")
sa.update(models.GitHubAppCredential)
GitHubAppCredential.__table__.update()
update(table("github_app_credentials"))
text("UPDATE github_app_credentials SET app_id = 'x'")
"update public.github_app_credentials set revoked_at = now()"
session.query(GitHubAppCredential).filter(x).update({"app_id": "y"})
text(f"UPDATE {column.table} SET {column.column} = :new")
"""
    assert writes_in(sample) == [2, 3, 4, 5, 6, 7, 8, 9]


def test_the_detector_leaves_orm_writes_and_reads_alone() -> None:
    sample = """
credential.private_key_encrypted = "x"
session.add(GitHubAppCredential(app_id="1"))
select(GitHubAppCredential).where(GitHubAppCredential.id == 1)
update(GitHubAppInstallation).values(project_id=None)
text("SELECT * FROM github_app_credentials")
f"updated {count} rows"
payload.update({"a": 1})
"""
    assert writes_in(sample) == []


def test_no_core_update_of_app_credentials_outside_the_allowed_one() -> None:
    offenders = {}
    for path in BACKEND.rglob("*.py"):
        relative = path.relative_to(BACKEND)
        if SKIPPED_DIRS & set(relative.parts):
            continue
        lines = writes_in(path.read_text(encoding="utf-8"))
        if lines and relative.as_posix() not in ALLOWED:
            offenders[relative.as_posix()] = lines
    assert offenders == {}, (
        "write github_app_credentials through ORM instances so the listener that "
        f"turns post_commit_statuses off runs: {offenders}"
    )
    # The allowed file still has its statement, so the allowance is not stale.
    for name in ALLOWED:
        assert writes_in((BACKEND / name).read_text(encoding="utf-8")), name


def test_the_allowed_rewrite_only_re_encrypts_registered_columns() -> None:
    """Key rotation may touch the credential table only through the registry."""
    from core.encrypted_columns import ENCRYPTED_COLUMNS

    columns = {c.column for c in ENCRYPTED_COLUMNS if c.table == TABLE}
    assert columns == {"private_key_encrypted", "webhook_secret_encrypted"}
    source = (BACKEND / "services/key_rotation_service.py").read_text(encoding="utf-8")
    assert "ENCRYPTED_COLUMNS" in source
    assert "decrypt" in source and "encrypt_secret(plaintext" in source
