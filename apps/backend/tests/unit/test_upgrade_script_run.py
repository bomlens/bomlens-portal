# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/upgrade.sh from start to end, against a stand-in docker-compose.

What it leaves behind when a step fails, and what it tells the operator then.
The stand-in keeps the state that decides that: which release the backend
container is, whether containers exist, and the schema revision.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from scripts import backfill_self_scan_runs

REPO_ROOT = Path(__file__).resolve().parents[4]
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not installed")

OWNER = "postgresql+asyncpg://trustedoss:own-pw@postgres:5432/trustedoss"
APP = "postgresql+asyncpg://trustedoss_app:app-pw@postgres:5432/trustedoss"

FAKE_COMPOSE = """#!{python}
import json, os, sys
root = {root!r}
def get(name, default=""):
    path = root + "/state/" + name
    return open(path).read() if os.path.exists(path) else default
def put(name, value):
    open(root + "/state/" + name, "w").write(value)
args = sys.argv[1:]
while args[0] == "-f":
    args = args[2:]
with open(root + "/calls", "a") as fh:
    fh.write(json.dumps(args) + "\\n")
env = dict(l.strip().split("=", 1) for l in open(root + "/.env") if "=" in l and l[0] != "#")
split = "trustedoss_app" in env["DATABASE_URL_APP"]
sub = args.pop(0)
if get("fail") == sub + " " + " ".join(args):
    sys.exit("stand-in: made to fail")
def migrate(as_owner):
    if not as_owner:
        sys.exit("permission denied for schema public")
    if get("migration"):
        put("schema", get("migration"))
        sys.exit("migration failed part way")
    put("schema", "0145")
if sub == "ps":
    if args == ["-q", "postgres"]:
        print("postgres-id")
    elif args == ["-q", "backend"] and get("backend"):
        print("backend-id")
elif sub == "up":
    if args[1:] != ["postgres"]:
        put("backend", env["IMAGE_TAG"])
        if not split:
            try:
                migrate(True)
            except SystemExit:
                pass
        if args == ["-d"] and get("schema") != "0145":
            sys.exit("dependency failed to start: container backend is unhealthy")
elif sub == "rm":
    put("backend", "")
elif sub == "run":
    if "--entrypoint" in args and get("owner-check"):
        sys.exit(get("owner-check"))
elif sub == "exec":
    if "postgres" in args:
        query = args[-1]
        if query == "trustedoss_app":
            print(get("roles", "1"))
            sys.exit(0)
        print("t" if "to_regclass" in query else get("schema") if "version_num" in query else "")
    elif "alembic" in args:
        migrate("DATABASE_URL" in args or not split)
    elif "scripts.sca_verdict_cutover" in args:
        print("pairs_left: 0")
"""

FAKE_DOCKER = """#!/bin/sh
case "$*" in
  *Config.Image*) echo "ghcr.io/bomlens/bomlens-portal-backend:$(cat '{root}/state/backend')" ;;
  *State.Running*) echo true ;;
  *Health.Status*) [ "$(cat '{root}/state/schema')" = 0145 ] && echo healthy || echo unhealthy ;;
esac
"""

FAKE_BACKUP = """#!/usr/bin/env bash
mkdir -p "$BACKUP_DIR"
cat state/schema > "$BACKUP_DIR/postgres.sql.gz"
"""


class _Host:
    """An installation on 0.30.2, about to go to 0.31.0."""

    def __init__(self, root: Path, *, split: bool) -> None:
        self.root = root
        shutil.copytree(REPO_ROOT / "scripts", root / "scripts")
        (root / "scripts" / "backup.sh").write_text(FAKE_BACKUP)
        for name in ("docker-compose.yml", ".env.example"):
            shutil.copy(REPO_ROOT / name, root / name)
        (root / ".env").write_text(
            f"SECRET_KEY={'k' * 64}\nIMAGE_TAG=0.31.0\n"
            f"DATABASE_URL={OWNER}\nDATABASE_URL_OWNER={OWNER}\n"
            f"DATABASE_URL_APP={APP if split else OWNER}\n"
            f"AUTO_MIGRATE={'false' if split else 'true'}\n"
        )
        bin_dir = root / "bin"
        bin_dir.mkdir()
        for name, body in {
            "docker-compose": FAKE_COMPOSE.format(python=sys.executable, root=str(root)),
            "docker": FAKE_DOCKER.format(root=root),
            "sleep": "#!/bin/sh\n",
        }.items():
            (bin_dir / name).write_text(body)
            (bin_dir / name).chmod(0o755)
        (root / "state").mkdir()
        self.set(backend="0.30.2", schema="0116")

    def set(self, **values: str) -> None:
        for name, value in values.items():
            (self.root / "state" / name.replace("_", "-")).write_text(value)

    def get(self, name: str) -> str:
        return (self.root / "state" / name).read_text()

    def upgrade(self) -> subprocess.CompletedProcess[str]:
        assert BASH is not None
        (self.root / "calls").write_text("")
        return subprocess.run(  # noqa: S603 - fixed argv, test only
            [BASH, "scripts/upgrade.sh"],
            cwd=self.root,
            env={
                "PATH": f"{self.root}/bin:{os.environ['PATH']}",
                "HOME": str(self.root),
                "UPGRADE_SKIP_REGISTRY_CHECK": "true",
            },
            capture_output=True,
            text=True,
            timeout=120,
        )

    def calls(self) -> list[list[str]]:
        return [json.loads(line) for line in (self.root / "calls").read_text().splitlines()]

    def backups(self) -> list[Path]:
        return sorted(p for p in (self.root / "backups").iterdir() if p.is_dir())

    @property
    def state_file(self) -> Path:
        return self.root / "backups" / ".upgrade-in-progress"


@pytest.fixture(params=[True, False], ids=["split", "single"])
def host(request: pytest.FixtureRequest, tmp_path: Path) -> _Host:
    return _Host(tmp_path, split=request.param)


def _way_back(result: subprocess.CompletedProcess[str]) -> tuple[bool, str]:
    """Whether the steps name 0.30.2, and the backup they name."""
    text = result.stdout
    assert text.count("To go back to ") == 1, text + result.stderr
    named = text.split("in the upgrade guide with backup=", 1)[1].split("\n", 1)[0].rstrip(".")
    return "Set IMAGE_TAG=0.30.2 in .env" in text, named


def test_an_upgrade_runs_to_the_end(host: _Host) -> None:
    result = host.upgrade()
    assert result.returncode == 0, result.stdout + result.stderr
    assert host.get("schema") == "0145"
    (backup,) = host.backups()
    assert _way_back(result) == (True, f"backups/{backup.name}")
    assert not host.state_file.exists()
    assert "own-pw" not in result.stdout + result.stderr + json.dumps(host.calls())


def _positions(host: _Host, *words: str) -> list[int]:
    return [i for i, call in enumerate(host.calls()) if set(words) <= set(call)]


def test_the_records_for_earlier_scans_follow_the_migration(host: _Host) -> None:
    """The step writes to tables the migration creates."""
    assert host.upgrade().returncode == 0
    (migration,) = _positions(host, "alembic", "upgrade", "head")
    (step,) = _positions(host, "exec", "python", "-m", backfill_self_scan_runs.__spec__.name)
    assert migration < step


def test_an_upgrade_completes_without_the_records_for_earlier_scans(host: _Host) -> None:
    host.set(fail=f"exec -T backend python -m {backfill_self_scan_runs.__spec__.name}")
    result = host.upgrade()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "stand-in: made to fail" in result.stderr
    assert "could not record them" in result.stdout + result.stderr
    assert "Upgrade complete" in result.stdout


def test_a_migration_that_fails_stops_the_upgrade(host: _Host) -> None:
    host.set(migration="0120")
    result = host.upgrade()
    assert result.returncode != 0
    assert "the upgrade stopped here" in result.stderr
    assert "Upgrade complete" not in result.stdout
    assert _positions(host, backfill_self_scan_runs.__spec__.name) == []
    (backup,) = host.backups()
    assert _way_back(result) == (True, f"backups/{backup.name}")


def test_a_second_run_still_names_the_first_release_and_backup(host: _Host) -> None:
    """By then the running release is the new one, and the backup the second
    run takes holds a partly migrated database."""
    host.set(migration="0120")
    host.upgrade()
    (first,) = host.backups()
    named = host.state_file.read_text().replace(first.name, "first")
    first.rename(first.with_name("first"))
    host.state_file.write_text(named)

    for _ in range(2):
        again = host.upgrade()
        assert again.returncode != 0
        assert _way_back(again) == (True, "backups/first")
        taken = max(b.name for b in host.backups() if b.name != "first")
        assert f"The backup this run took is backups/{taken}." in again.stdout
        assert f"It was taken on {date.today():%Y-%m-%d}" in again.stdout
    host.set(migration="")
    last = host.upgrade()
    assert last.returncode == 0, last.stdout + last.stderr
    assert _way_back(last) == (True, "backups/first")
    assert not host.state_file.exists()


def test_the_same_release_on_a_changed_schema_is_an_unfinished_upgrade(host: _Host) -> None:
    """The images went back to the old release; the database did not."""
    old = host.root / "backups" / "old"
    old.mkdir(parents=True)
    (old / "postgres.sql.gz").touch()
    host.state_file.write_text("0.30.2\n0.31.0\n0116\nbackups/old\n")
    host.set(schema="0120")
    assert _way_back(host.upgrade()) == (True, "backups/old")


@pytest.mark.parametrize("stale", ["other-target", "no-backup", "rolled-back"])
def test_an_old_note_is_not_used(host: _Host, stale: str) -> None:
    (host.root / "backups" / "old").mkdir(parents=True)
    if stale != "no-backup":
        (host.root / "backups" / "old" / "postgres.sql.gz").touch()
    target = "0.30.9" if stale == "other-target" else "0.31.0"
    host.state_file.write_text(f"0.30.2\n{target}\n0116\nbackups/old\n")
    if stale != "rolled-back":
        host.set(schema="0120", backend="0.31.0")
    result = host.upgrade()
    assert result.returncode == 0, result.stdout + result.stderr
    (new,) = [b for b in host.backups() if b.name != "old"]
    assert _way_back(result) == (stale == "rolled-back", f"backups/{new.name}")
    assert ("did not finish here" in result.stdout) == (stale != "rolled-back")


@pytest.mark.parametrize("why", ["owner", "auto-migrate"])
def test_what_the_migration_needs_is_checked_while_everything_runs(
    tmp_path: Path, why: str
) -> None:
    host = _Host(tmp_path, split=True)
    if why == "owner":
        host.set(owner_check="the owner role cannot sign in")
    else:
        env = tmp_path / ".env"
        env.write_text(env.read_text().replace("AUTO_MIGRATE=false", "AUTO_MIGRATE=true"))
    result = host.upgrade()
    assert result.returncode != 0
    assert "containers have not been touched" in result.stderr
    assert [c for c in host.calls() if c[0] in ("stop", "rm", "up")] == []


def test_a_missing_runtime_role_is_found_while_everything_runs(tmp_path: Path) -> None:
    """The backend could not sign in after the restart, and said only that."""
    host = _Host(tmp_path, split=True)
    host.set(roles="0")
    result = host.upgrade()
    assert result.returncode == 1
    assert "does not exist" in result.stderr
    assert "scripts/postgres-init.sh" in result.stderr
    assert not [c for c in host.calls() if c[0] in ("rm", "stop", "up")]


def test_a_tag_that_replaces_a_pinned_digest_is_named(tmp_path: Path) -> None:
    host = _Host(tmp_path, split=False)
    with (tmp_path / ".env").open("a") as env:
        env.write("DOCKER_SOCKET_PROXY_IMAGE=example.com/proxy:1\n")
    assert "DOCKER_SOCKET_PROXY_IMAGE=example.com/proxy:1 in .env replaces" in host.upgrade().stdout
    (tmp_path / ".env").write_text(
        (tmp_path / ".env").read_text().replace("proxy:1", "proxy:1@sha256:" + "0" * 64)
    )
    host.set(backend="0.30.2", schema="0116")
    assert "replaces the digest" not in host.upgrade().stdout
