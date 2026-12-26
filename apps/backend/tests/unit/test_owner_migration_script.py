# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/lib/owner_migration.sh: the migration of a role-separated install.

The stand-in ``docker-compose`` keeps the two facts that matter: the runtime
role cannot migrate, and starting the whole stack fails while the backend is
not healthy, which it is only once the schema is at HEAD.
"""

from __future__ import annotations

import json
import os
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
SPLIT = (
    f"DATABASE_URL={OWNER}\nDATABASE_URL_OWNER={OWNER}\n"
    f"DATABASE_URL_APP={APP}\nAUTO_MIGRATE=false\n"
)
SINGLE = f"DATABASE_URL={OWNER}\nDATABASE_URL_OWNER={OWNER}\nDATABASE_URL_APP={OWNER}\n"

FAKE_COMPOSE = """#!{python}
import json, os, sys
root = {root!r}
args = sys.argv[1:]
with open(root + "/calls", "a") as fh:
    fh.write(json.dumps(args) + "\\n")
migrated = os.path.exists(root + "/migrated")
env = dict(l.strip().split("=", 1) for l in open(root + "/.env") if "=" in l)
while args[0] == "-f":
    args = args[2:]
if args[:2] == ["up", "-d"]:
    owner_in_container = "trustedoss:" in env.get("DATABASE_URL_APP", env.get("DATABASE_URL", ""))
    if owner_in_container and os.path.exists(root + "/can-migrate"):
        open(root + "/migrated", "w").close()
        open(root + "/healthy", "w").close()
    if os.path.exists(root + "/no-up"):
        sys.exit("cannot start")
    if len(args) == 2 and not os.path.exists(root + "/healthy"):
        sys.exit("dependency failed to start: container backend is unhealthy")
    sys.exit(0)
if args[0] == "run":
    sys.exit(open(root + "/owner-check").read() if os.path.exists(root + "/owner-check") else 0)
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
    sys.exit(7 if os.path.exists(root + "/not-live") else 0)
assert args == ["alembic", "upgrade", "head"], args
if "trustedoss:" not in dsn or not os.path.exists(root + "/can-migrate"):
    sys.exit("permission denied for schema public")
if os.path.exists(root + "/migration-fails"):
    sys.exit("migration failed")
open(root + "/migrated", "w").close()
"""


class _Host:
    def __init__(self, root: Path, env: str, *, can_migrate: bool = True) -> None:
        self.root = root
        (root / ".env").write_text(env)
        (root / "bin").mkdir()
        for name, body in {
            "docker-compose": FAKE_COMPOSE.format(python=sys.executable, root=str(root)),
            # Healthy one look after the migration, as with a healthcheck interval.
            "docker": (
                f"#!/bin/sh\ncd '{root}'\n"
                "if [ -e healthy ]; then echo healthy; exit; fi\n"
                "echo unhealthy; [ -e migrated ] && [ ! -e never-healthy ] && touch healthy\n"
            ),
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


@pytest.mark.parametrize(
    ("line", "value"),
    [
        ("DATABASE_URL_OWNER=v", "v"),
        ("DATABASE_URL_OWNER=old\nDATABASE_URL_OWNER=v", "v"),
        ("DATABASE_URL_OWNER='v # w'", "v # w"),
        ('DATABASE_URL_OWNER="v"  # why', "v"),
        ("DATABASE_URL_OWNER=v # why", "v"),
        ("DATABASE_URL_OWNER=v#w", "v#w"),
        ("DATABASE_URL_OWNER=#w\nDATABASE_URL=v", "v"),
        ("DATABASE_URL_OWNER=  # w\nDATABASE_URL=v", "v"),
        ("DATABASE_URL_OWNER= v  ", "v"),
        ("DATABASE_URL_OWNER=v\r", "v"),
        ("DATABASE_URL_OWNER='v'\r", "v"),
        ("export DATABASE_URL_OWNER=v", "v"),
        ("DATABASE_URL_OWNER=v?ssl=a=b", "v?ssl=a=b"),
        ("DATABASE_URL=v", "v"),
        ("DATABASE_URL_OWNER=\nDATABASE_URL=v", "v"),
    ],
)
def test_a_value_is_read_as_compose_reads_it(tmp_path: Path, line: str, value: str) -> None:
    host = _Host(tmp_path, line + "\n")
    assert host.run("owner_dsn").stdout == value


@pytest.mark.parametrize(
    ("owner", "app", "split"),
    [
        (OWNER, APP, True),
        (OWNER, OWNER, False),
        # One role: the DSNs may differ in everything but the name.
        (OWNER, OWNER.replace("own&er|pw", "new-pw"), False),
        (OWNER, OWNER.replace("@postgres:5432", "@10.0.0.5:6432"), False),
        (OWNER, OWNER + "?ssl=disable", False),
        (OWNER, OWNER + "\r", False),
        (OWNER, OWNER + "   # runtime", False),
        (OWNER, "'" + OWNER + "'", False),
        ("", APP, True),
        (OWNER, "", False),
    ],
)
def test_separate_roles_are_two_role_names(
    tmp_path: Path, owner: str, app: str, split: bool
) -> None:
    env = f"DATABASE_URL={OWNER}\nDATABASE_URL_OWNER={owner}\nDATABASE_URL_APP={app}\n"
    assert _Host(tmp_path, env).run("is_role_separated").returncode == (0 if split else 1)


def test_without_the_app_dsn_the_containers_use_the_main_one(tmp_path: Path) -> None:
    env = f"DATABASE_URL={APP}\nDATABASE_URL_OWNER={OWNER}\n"
    assert _Host(tmp_path, env).run("is_role_separated").returncode == 0


def test_one_role_whose_containers_do_not_start_is_reported(tmp_path: Path) -> None:
    host = _Host(tmp_path, SINGLE)
    (tmp_path / "no-up").touch()
    assert host.run(f"if ! {_START}; then exit 7; fi").returncode == 7
    assert not [c for c in host.calls() if "alembic" in c]


def test_a_migration_that_fails_is_reported_even_with_a_healthy_backend(tmp_path: Path) -> None:
    host = _Host(tmp_path, SPLIT)
    (tmp_path / "healthy").touch()
    (tmp_path / "migration-fails").touch()
    assert host.run(f"if ! {_START}; then exit 7; fi").returncode == 7
    assert [c for c in host.calls() if c[2:] == ["up", "-d"]] == []


def test_one_role_with_an_old_owner_password_migrates_with_the_runtime_dsn(
    tmp_path: Path,
) -> None:
    """The containers hold the current one; .env's owner line was forgotten."""
    host = _Host(tmp_path, SINGLE.replace("OWNER=" + OWNER, "OWNER=" + OWNER.replace("own", "old")))
    assert host.run(_START).returncode == 0
    assert all("DATABASE_URL" not in " ".join(c) for c in host.calls())


def test_a_single_role_that_does_not_migrate_at_start_is_started_in_stages(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path, SINGLE + "AUTO_MIGRATE=false\n")
    assert host.run(_START).returncode == 0
    assert [c[2:] for c in host.calls() if "up" in c][0] == [
        "up",
        "-d",
        "postgres",
        "redis",
        "backend",
    ]


@pytest.mark.parametrize("obstacle", ["no-up", "not-live", "never-healthy"])
def test_a_start_that_fails_is_reported_and_goes_no_further(tmp_path: Path, obstacle: str) -> None:
    host = _Host(tmp_path, SPLIT)
    (tmp_path / obstacle).touch()
    assert host.run(f"if ! {_START}; then exit 7; fi").returncode == 7
    assert [c for c in host.calls() if c[2:] == ["up", "-d"]] == []
    migrated = [c for c in host.calls() if "alembic" in c]
    assert bool(migrated) == (obstacle == "never-healthy")


@pytest.mark.parametrize(
    ("env", "passes"),
    [
        (SPLIT, True),
        (SPLIT.replace("AUTO_MIGRATE=false", "AUTO_MIGRATE=true"), False),
        (SPLIT.replace("AUTO_MIGRATE=false\n", ""), False),
        (SINGLE, True),
    ],
    ids=["split", "auto-migrate-on", "auto-migrate-unset", "single"],
)
def test_the_preflight_names_auto_migrate(tmp_path: Path, env: str, passes: bool) -> None:
    result = _Host(tmp_path, env).run("owner_migration_preflight docker-compose")
    assert (result.returncode == 0) is passes
    assert ("AUTO_MIGRATE=false" in result.stdout) is not passes


def test_the_preflight_fails_when_the_owner_check_does(tmp_path: Path) -> None:
    host = _Host(tmp_path, SPLIT)
    (tmp_path / "owner-check").write_text("cannot sign in")
    result = host.run("owner_migration_preflight docker-compose")
    assert result.returncode != 0
    assert "own&er" not in result.stdout + result.stderr + json.dumps(host.calls())


def test_one_role_starts_everything_and_then_migrates(tmp_path: Path) -> None:
    host = _Host(tmp_path, SINGLE)
    assert host.run(_START).returncode == 0
    assert [c[2:] for c in host.calls()] == [
        ["up", "-d"],
        ["exec", "-T", "backend", "alembic", "upgrade", "head"],
    ]


def _owner_check(dsn: str) -> subprocess.CompletedProcess[str]:
    """The program the preflight runs in the backend image."""
    source = SCRIPT.read_text()
    program = source.split("--entrypoint python backend -c '", 1)[1].split("\n'\n", 1)[0]
    return subprocess.run(  # noqa: S603 - fixed argv, test only
        [sys.executable, "-c", program],
        cwd=SCRIPT.parents[2] / "apps" / "backend",
        env={**os.environ, "DATABASE_URL": dsn, "DATABASE_URL_OWNER": "", "PYTHONPATH": "."},
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.parametrize(
    "dsn",
    [
        "postgresql+asyncpg://trustedoss:s3cret@127.0.0.1:1/x",
        "postgresql+asyncpg://trustedoss:s3cret/with@slash@127.0.0.1:1/x",
        "postgresql+asyncpg://trustedoss:s3cret%zz@127.0.0.1:1/x",
        "postgresql+asyncpg://trustedoss:pw@127.0.0.1:s3cret/x",
        "s3cret",
    ],
)
def test_the_owner_check_never_quotes_the_dsn(dsn: str) -> None:
    result = _owner_check(dsn)
    assert result.returncode == 1
    assert "cannot sign in to postgres" in result.stderr
    assert "s3cret" not in result.stderr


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
