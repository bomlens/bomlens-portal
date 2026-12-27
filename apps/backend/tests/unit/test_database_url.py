# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""An operator command reads its database URL, or names the variable only."""

from __future__ import annotations

import os
import subprocess
import sys
import traceback
from pathlib import Path

import pytest

from core.config import database_url, database_url_owner
from core.database_url import DatabaseUrlError, database_url_from
from scripts.reencrypt_secrets import _database_url as _owner_url

BACKEND = Path(__file__).resolve().parents[2]
SECRET = "s3cretpw"
URL = f"postgresql+asyncpg://owner:{SECRET}@localhost:1/portal"

#: Each one puts the secret into the error SQLAlchemy or a driver raises.
UNUSABLE = {
    "one quote": f'"{URL}',
    "no scheme": f"owner:{SECRET}@localhost:1/portal",
    "read as the port": f"postgresql+asyncpg://owner:{SECRET}",
    "read as the host": f"postgresql+asyncpg://owner:a@{SECRET}@localhost:1/portal",
    "read as the database": f"postgresql+asyncpg://owner:a@1/{SECRET}@localhost:1/portal",
    "read as an option": f"postgresql+asyncpg://owner:a@localhost:1/x?{SECRET}=1@localhost/portal",
    "read as text after a question mark": f"postgresql+asyncpg://owner:a@{SECRET}?x@localhost/portal",
    "read as the driver": f"postgresql+{SECRET}://owner:a@localhost:1/portal",
}
unusable = pytest.mark.parametrize("url", UNUSABLE.values(), ids=UNUSABLE.keys())


@pytest.fixture(autouse=True)
def _no_url(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("DATABASE_URL_OWNER", "DATABASE_URL", "DATABASE_URL_APP"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("written", [URL, f'"{URL}"', f"'{URL}'", f' "{URL}" \n', f'" {URL} "'])
def test_blanks_and_a_pair_of_quotes_are_dropped(
    monkeypatch: pytest.MonkeyPatch, written: str
) -> None:
    monkeypatch.setenv("DATABASE_URL_OWNER", written)
    assert _owner_url() == URL
    assert database_url_owner() == URL


@pytest.mark.parametrize("empty", ["", " ", '""', "''"])
def test_an_empty_owner_url_leaves_the_next_variable(
    monkeypatch: pytest.MonkeyPatch, empty: str
) -> None:
    monkeypatch.setenv("DATABASE_URL_OWNER", empty)
    assert _owner_url() == ""
    monkeypatch.setenv("DATABASE_URL", f'"{URL}"')
    assert _owner_url() == URL


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://owner:p%40ss%2Fword@db/portal",
        "postgresql+psycopg2://owner:pw@[::1]:5432/portal",
        "postgresql+asyncpg:///portal?host=/cloudsql/project:region:instance",
        "postgresql+asyncpg://owner@server:pw@db/portal",
        "postgresql://owner@REALM@db/portal",
        "postgresql://owner:pw@db/portal?application_name=ops@corp",
        "postgresql://owner:pw@/portal?host=/run/a@b",
        "postgresql://owner:pw@db/d@b",
        "postgresql://owner:p/w#x?y@db/portal",
        "postgresql+asyncpg://owner:pw@/portal?host=a:1&host=b",
        "postgresql://owner:pw@db/portal?application_name=ops%40corp",
        "postgresql://owner:p?w@db/portal?application_name=ops",
        "postgresql://owner?x@db/portal",
    ],
)
def test_a_url_that_works_is_returned_as_it_is(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    monkeypatch.setenv("DATABASE_URL", url)
    assert database_url_from("DATABASE_URL") == url


@unusable
def test_the_error_holds_the_name_and_no_part_of_the_value(
    monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    monkeypatch.setenv("DATABASE_URL_OWNER", url)
    # A usable second variable is not a reason to run as another role.
    monkeypatch.setenv("DATABASE_URL", URL.replace(SECRET, "other"))
    with pytest.raises(DatabaseUrlError, match="DATABASE_URL_OWNER") as raised:
        _owner_url()
    # Also what a logger that ignores ``from None`` would follow.
    assert raised.value.__cause__ is None and raised.value.__context__ is None
    assert SECRET not in "".join(traceback.format_exception(raised.value))


@pytest.mark.parametrize("name", ["DATABASE_URL_APP", "DATABASE_URL"])
def test_the_application_reads_it_the_same_way(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv(name, f'"{URL}"')
    assert database_url() == URL
    # Read at each call.
    monkeypatch.setenv(name, UNUSABLE["read as the port"])
    with pytest.raises(DatabaseUrlError, match=name) as raised:
        database_url()
    assert raised.value.__cause__ is None and raised.value.__context__ is None
    assert SECRET not in "".join(traceback.format_exception(raised.value))


@pytest.mark.parametrize("name", ["DATABASE_URL_OWNER", "DATABASE_URL"])
@pytest.mark.parametrize(
    "command",
    [
        ("scripts.anonymise_user", {"CLEAN_ALREADY_ANONYMISED": "yes", "CONFIRM": "yes"}),
        ("scripts.anonymise_user", {"SUBJECT_USER_ID": "0" * 32, "CONFIRM": "yes"}),
        ("scripts.reencrypt_secrets", {"MODE": "count"}),
    ],
    ids=["clean", "anonymise", "reencrypt"],
)
def test_a_command_prints_the_name_and_no_part_of_the_value(
    command: tuple[str, dict[str, str]], name: str
) -> None:
    module, settings = command
    for label, url in UNUSABLE.items():
        result = subprocess.run(  # noqa: S603 - fixed argv, test only
            [sys.executable, "-m", module],
            cwd=BACKEND,
            env={**os.environ, **settings, name: url},
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert SECRET not in result.stdout + result.stderr, label
        assert result.returncode == 2, (label, result.stderr)
        assert result.stderr.startswith(f"{name} is not a valid PostgreSQL URL"), label
        assert "Traceback" not in result.stderr, label
