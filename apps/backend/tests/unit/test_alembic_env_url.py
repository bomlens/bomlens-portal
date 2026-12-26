# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A DSN alembic cannot parse is reported without quoting any of it."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("dsn", ["postgresql://u:pw@db:s3cret/x", "s3cret"])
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
