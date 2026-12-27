# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A DSN alembic cannot use is reported without quoting any of it."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("dsn", ["postgresql://u:pw@db:s3cret/x", "s3cret", "postgresql://u:p@s3cret@localhost/x"])
def test_a_url_that_does_not_parse_is_not_quoted(dsn: str) -> None:
    result = subprocess.run(  # noqa: S603 - fixed argv, test only
        [sys.executable, "-m", "alembic", "upgrade", "head", "--sql"],
        cwd=BACKEND,
        env={**os.environ, "DATABASE_URL": dsn, "DATABASE_URL_OWNER": dsn},
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode != 0
    assert "Percent-encode the special characters" in result.stderr, result.stderr
    assert "s3cret" not in result.stdout + result.stderr
    assert "Traceback" not in result.stderr
    # The scripts hand the owner's URL over as DATABASE_URL.
    assert "DATABASE_URL_OWNER, or DATABASE_URL" in result.stderr


def test_the_container_says_so_at_start_and_does_not_retry() -> None:
    result = subprocess.run(  # noqa: S603 - fixed argv, test only
        ["/bin/sh", str(BACKEND / "docker-entrypoint.sh"), "echo", "started"],
        cwd=BACKEND,
        env={
            **os.environ,
            "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
            "AUTO_MIGRATE": "true",
            "DATABASE_URL": "postgresql://u:p@s3cret@localhost/x",
            "DATABASE_URL_OWNER": "",
        },
        capture_output=True,
        text=True,
        timeout=120,
    )
    printed = result.stdout + result.stderr
    assert result.returncode == 1, printed
    assert "ERROR: The migration cannot start: DATABASE_URL_OWNER, or DATABASE_URL" in printed
    assert "retrying" not in printed and "started" not in printed
    assert "s3cret" not in printed
