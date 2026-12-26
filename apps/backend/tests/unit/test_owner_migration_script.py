# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/lib/owner_migration.sh: the migration of a role-separated install.

The stand-in ``docker-compose`` keeps the two facts that matter: the runtime
role cannot migrate, and starting the whole stack fails while the backend is
not healthy, which it is only once the schema is at HEAD.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
SCRIPT = REPO_ROOT / "scripts" / "lib" / "owner_migration.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not installed")

OWNER = "postgresql+asyncpg://trustedoss:own&er|pw@postgres:5432/trustedoss"
APP = "postgresql+asyncpg://trustedoss_app:app-pw@postgres:5432/trustedoss"
SPLIT = f"DATABASE_URL={OWNER}\nDATABASE_URL_OWNER={OWNER}\nDATABASE_URL_APP={APP}\n"
SINGLE = f"DATABASE_URL={OWNER}\nDATABASE_URL_OWNER={OWNER}\nDATABASE_URL_APP={OWNER}\n"

FAKE_COMPOSE = """#!{python}
import json, os, sys
root = {root!r}
args = sys.argv[1:]
with open(root + "/calls", "a") as fh:
    fh.write(json.dumps(args) + "\\n")
migrated = os.path.exists(root + "/migrated")
env = dict(l.rstrip("\\n").split("=", 1) for l in open(root + "/.env") if "=" in l)
while args[0] == "-f":
    args = args[2:]
if args[:2] == ["up", "-d"]:
    owner_in_container = "trustedoss:" in env.get("DATABASE_URL_APP", env.get("DATABASE_URL", ""))
    if owner_in_container and os.path.exists(root + "/can-migrate"):
        open(root + "/migrated", "w").close()
        migrated = True
    if len(args) == 2 and not migrated:
        sys.exit("dependency failed to start: container backend is unhealthy")
    sys.exit(0)
if args[0] == "ps":
    print("cid")
    sys.exit(0)
assert args[:2] == ["exec", "-T"], args
args = args[2:]
# The container's own value, unless the caller hands over its own by name.
dsn = env.get("DATABASE_URL_APP", env.get("DATABASE_URL", ""))
while args[0] == "-e":
    name, eq, value = args[1].partition("=")
    dsn = value if eq else os.environ[name]
    args = args[2:]
assert args.pop(0) == "backend"
if args[0] == "curl":
    sys.exit(0)
assert args == ["alembic", "upgrade", "head"], args
if "trustedoss:" not in dsn or not os.path.exists(root + "/can-migrate"):
    sys.exit("permission denied for schema public")
open(root + "/migrated", "w").close()
"""


class _Host:
    def __init__(self, root: Path, env: str, *, can_migrate: bool = True) -> None:
        self.root = root
        (root / ".env").write_text(env)
        (root / "bin").mkdir()
        for name, body in {
            "docker-compose": FAKE_COMPOSE.format(python=sys.executable, root=str(root)),
            "docker": f"#!/bin/sh\ntest -e '{root}/migrated' && echo healthy || echo starting\n",
            "sleep": "#!/bin/sh\n",
        }.items():
            (root / "bin" / name).write_text(body)
            (root / "bin" / name).chmod(0o755)
        if can_migrate:
            (root / "can-migrate").touch()

    def run(self, call: str) -> subprocess.CompletedProcess[str]:
        assert BASH is not None
        return subprocess.run(  # noqa: S603 - fixed argv, test only
            [BASH, "-c", f'set -euo pipefail; source "{SCRIPT}"; {call}'],
            cwd=self.root,
            env={"PATH": f"{self.root}/bin:/usr/bin:/bin"},
            capture_output=True,
            text=True,
            timeout=60,
        )

    def calls(self) -> list[list[str]]:
        return [json.loads(line) for line in (self.root / "calls").read_text().splitlines()]

    @property
    def migrated(self) -> bool:
        return (self.root / "migrated").exists()


_START = "start_stack_and_migrate docker-compose -f docker-compose.yml"


def test_a_role_separated_stack_migrates_before_the_rest_starts(tmp_path: Path) -> None:
    host = _Host(tmp_path, SPLIT)
    result = host.run(_START)
    assert result.returncode == 0, result.stdout + result.stderr
    assert host.migrated
    ups = [c[2:] for c in host.calls() if "up" in c]
    assert ups == [["up", "-d", "postgres", "redis", "backend"], ["up", "-d"]]


def test_quotes_around_a_dsn_are_dropped_like_compose_does(tmp_path: Path) -> None:
    host = _Host(tmp_path, f"DATABASE_URL_OWNER='{OWNER}'\nDATABASE_URL_APP=\"{APP}\"\n")
    result = host.run('owner_dsn; is_role_separated && echo " split"')
    assert result.stdout == f"{OWNER} split\n"


def test_one_role_starts_everything_and_then_migrates(tmp_path: Path) -> None:
    host = _Host(tmp_path, SINGLE)
    assert host.run(_START).returncode == 0
    assert [c[2:] for c in host.calls()] == [
        ["up", "-d"],
        ["exec", "-T", "backend", "alembic", "upgrade", "head"],
    ]


@pytest.mark.parametrize("env", [SPLIT, SINGLE], ids=["split", "single"])
def test_a_migration_that_fails_is_reported(tmp_path: Path, env: str) -> None:
    host = _Host(tmp_path, env, can_migrate=False)
    assert host.run(f"if ! {_START}; then exit 7; fi").returncode == 7
    if env is SPLIT:
        assert ["-f", "docker-compose.yml", "up", "-d"] not in host.calls()


@pytest.mark.parametrize("call", [_START, "alembic_upgrade_as_owner docker-compose"])
def test_the_owner_dsn_is_in_no_argument_and_no_output(tmp_path: Path, call: str) -> None:
    host = _Host(tmp_path, SPLIT)
    result = host.run(call)
    assert host.migrated, result.stderr
    assert "own&er" not in json.dumps(host.calls())
    assert "own&er" not in result.stdout + result.stderr


def test_without_any_dsn_nothing_runs(tmp_path: Path) -> None:
    host = _Host(tmp_path, "APP_ENV=prod\n")
    assert host.run("alembic_upgrade_as_owner docker-compose").returncode == 1
    assert not (tmp_path / "calls").exists()


def test_both_scripts_use_it_and_neither_puts_the_dsn_on_a_command_line() -> None:
    def code(name: str) -> str:
        lines = (REPO_ROOT / "scripts" / name).read_text().splitlines()
        return "\n".join(ln for ln in lines if not ln.lstrip().startswith("#"))

    assert 'start_stack_and_migrate docker-compose "${COMPOSE_ARGS[@]}"' in code("upgrade.sh")
    assert 'alembic_upgrade_as_owner $DC "${COMPOSE_ARGS[@]}"' in code("install.sh")
    for name in ("upgrade.sh", "install.sh"):
        # A value after `-e NAME=` is in the host's process list.
        assert not re.search(r"-e (DATABASE_URL|\w*PASSWORD)=", code(name)), name
        # The only migration is the one in the shared file.
        assert "alembic upgrade head" not in code(name), name
