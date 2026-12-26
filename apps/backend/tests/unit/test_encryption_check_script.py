# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What restore.sh says about the encrypted values, and that the command runs.

The command was called by path, which fails in the image with "No module named
'core'", and restore.sh reported that failure as values left on an older key.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
BACKEND = REPO_ROOT / "apps" / "backend"
SCRIPT = REPO_ROOT / "scripts" / "lib" / "encryption_check.sh"
BASH = shutil.which("bash")

UNREADABLE = "cannot be read with the keys"
NO_KEY = "GITHUB_APP_ENCRYPTION_KEY is not set."
OLDER = "still on an older encryption key"
NOT_RUN = "the check did not run"


@pytest.mark.skipif(BASH is None, reason="bash is not installed")
@pytest.mark.parametrize(
    ("code", "output", "expected"),
    [
        (0, "Nothing is on an older key.", "nothing needs an older or missing key"),
        (1, "2 rows could not be opened by any configured key.", UNREADABLE),
        (1, "GITHUB_APP_ENCRYPTION_KEY is not set, but 1 row", NO_KEY),
        (1, "3 rows are still on an older key (3 the rewrite can move).", OLDER),
        (1, "ModuleNotFoundError: No module named 'core'", NOT_RUN),
        (2, "DATABASE_URL_OWNER or DATABASE_URL must be set", NOT_RUN),
    ],
)
def test_each_outcome_has_its_own_message(code: int, output: str, expected: str) -> None:
    assert BASH is not None
    done = subprocess.run(  # noqa: S603 - fixed argv, test only
        [
            BASH,
            "-c",
            'set -euo pipefail; ok() { echo "ok $1"; }; warn() { echo "! $1"; }; '
            f'source "{SCRIPT}"; report_encryption_check "$1" "$2"',
            "bash",
            str(code),
            output,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert expected in done.stdout
    for other in {UNREADABLE, NO_KEY, OLDER, NOT_RUN} - {expected}:
        assert other not in done.stdout
    if code:
        assert f"    {output}" in done.stdout


def test_the_documented_form_starts_from_the_app_folder() -> None:
    """MODE is refused before the database is touched, so this needs none."""
    done = subprocess.run(  # noqa: S603 - fixed argv, test only
        [sys.executable, "-m", "scripts.reencrypt_secrets"],
        cwd=BACKEND,
        env={"PATH": "/usr/bin:/bin", "MODE": "nonsense", "DATABASE_URL": "postgresql://x/y"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 2, done.stderr
    assert "MODE must be" in done.stderr


def test_nothing_tells_an_operator_to_run_it_by_path() -> None:
    places = [
        *(REPO_ROOT / "scripts").rglob("*.sh"),
        *(REPO_ROOT / "docs-site" / "docs").rglob("*.md"),
        *(REPO_ROOT / "docs-site" / "i18n").rglob("*.md"),
        BACKEND / "scripts" / "reencrypt_secrets.py",
    ]
    found = [str(p) for p in places if re.search(r"scripts/reencrypt_secrets\.py", p.read_text())]
    assert found == []
