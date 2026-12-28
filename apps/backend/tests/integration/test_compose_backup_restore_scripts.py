# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
scripts/backup.sh and scripts/restore.sh, run for real against a stand-in
docker-compose (#568).

Neither script had a test that executed it. Four defects lived there at once:
backup.sh archived a host directory while compose keeps the workspace in a
named volume, so every backup was DB-only; restore.sh replayed the dump with
neither ON_ERROR_STOP nor --single-transaction, so a dump that failed after
its DROP statements left an emptied database and exit 0; neither checked a
checksum; and both named only docker-compose.yml, which drops
docker-compose.override.yml.

The stand-in docker-compose on PATH records every call and runs what the
scripts ask a container to run on this host instead: ``exec``/``run`` on
``postgres`` become the real pg_dump/psql against a scratch database on the
test server, and ``sh`` on ``backend`` runs with WORKSPACE_HOST_PATH pointed at
a temporary directory that plays the workspace volume. The shell under test is
the real script, copied into a temporary install directory so its ``.env`` and
``backups/`` stay out of the checkout.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml
from sqlalchemy.engine import make_url

from tests._db_required import require_database_url

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[4]
# The owner role's password in each install's .env.
PASSWORD = "owner-password-in-dot-env"
SCRIPTS = REPO_ROOT / "scripts"

FAKE_COMPOSE = """#!{python}
import json, os, pathlib, sys, tempfile
args = sys.argv[1:]
files = []
while args and args[0] in ("-f", "--file"):
    files.append(args[1])
    args = args[2:]
with open(os.environ["FAKE_COMPOSE_LOG"], "a") as fh:
    fh.write(json.dumps({{"files": files, "argv": args}}) + "\\n")
sub, rest = args[0], args[1:]
services = os.environ["FAKE_SERVICES"].split()
if sub == "stop" and os.environ.get("FAKE_STOP_ERROR"):
    sys.exit(os.environ["FAKE_STOP_ERROR"])
if sub in ("stop", "rm", "up", "pull", "ps"):
    # Like docker-compose, one unknown name and nothing is done at all.
    for name in rest:
        if not name.startswith("-") and name not in services:
            sys.exit("No such service: " + name)
    if sub == "ps" and rest == ["-q", "backend"]:
        print("backend-container")
        sys.exit(0)
    if sub == "ps":
        # docker-compose warns on stderr on every call for some compose files.
        print("Some networks were defined but are not used", file=sys.stderr)
        print(os.environ.get("FAKE_CONTAINERS_LEFT", ""), end="")
        # docker-compose 1.29 lists the containers of `run` too.
        if not (pathlib.Path(os.environ["FAKE_COMPOSE_LOG"]).parent / "removed").exists():
            print(os.environ["FAKE_LEFT_PSQL"], end="")
        sys.exit(int(os.environ.get("FAKE_PS_EXIT", "0")))
    sys.exit(0)
if sub not in ("exec", "run"):
    sys.exit("fake docker-compose: unexpected subcommand " + sub)
entrypoint = None
passed_env = []
while rest and rest[0].startswith("-"):
    opt = rest.pop(0)
    if opt in ("-u", "--user", "-e", "--entrypoint", "--label"):
        value = rest.pop(0)
        if opt == "--entrypoint":
            entrypoint = value
        if opt == "-e":
            passed_env.append(value)
service = rest.pop(0)
if service not in services:
    sys.exit("No such service: " + service)
command = ([entrypoint] if entrypoint else []) + rest
env = dict(os.environ)
if service != "postgres" and command[:1] == ["psql"]:
    # Like docker-compose, `-e NAME` hands the container this shell's value.
    # FAKE_DOT_ENV_PASSWORD stands for the owner role's current password; the
    # scratch server has its own.
    if "PGPASSWORD" not in passed_env or "PGPASSWORD" not in os.environ:
        sys.exit("fake docker-compose: the owner password from .env did not reach psql")
    if os.environ["PGPASSWORD"] != os.environ["FAKE_DOT_ENV_PASSWORD"]:
        sys.exit('psql: error: FATAL:  password authentication failed for user "trustedoss"')
    env.pop("PGPASSWORD", None)
    env.update(value.split("=", 1) for value in passed_env if "=" in value)
    if os.environ.get("FAKE_SERVER_PGPASSWORD"):
        env["PGPASSWORD"] = os.environ["FAKE_SERVER_PGPASSWORD"]
if command[:2] == ["python", "-c"] and "walk_revisions" in command[2]:
    # The list of revisions the release knows: run for real on this checkout.
    if os.environ.get("FAKE_REVISIONS_FAIL"):
        sys.exit("fake docker-compose: the backend container did not start")
    os.chdir(os.environ["FAKE_BACKEND_DIR"])
    os.execv(sys.executable, [sys.executable, *command[1:]])
if command[:2] == ["python", "-c"]:
    # The check of the owner role's sign-in and ownership, before anything stops.
    sys.exit(os.environ.get("FAKE_OWNER_CHECK") or 0)
if os.environ.get("FAKE_SCHEMA_DUMP_FAILS") and "--schema-only" in command:
    # pg_dump loses its connection after it printed some of the privileges.
    print("GRANT SELECT,UPDATE ON TABLE public.restore_probe TO "
          + os.environ["FAKE_SCHEMA_DUMP_FAILS"] + ";")
    sys.exit("pg_dump: error: server closed the connection unexpectedly")
if os.environ.get("FAKE_CUT_BEFORE") and "ON_ERROR_STOP=1" in command:
    # restore.sh is killed: psql gets the input up to here and then its end.
    # Read only that far: restore.sh keeps its end open until psql answers.
    cut_before = os.environ["FAKE_CUT_BEFORE"].encode()
    kept = b""
    while cut_before not in kept:
        chunk = os.read(0, 65536)
        if not chunk:
            break
        kept += chunk
    kept = kept.split(cut_before)[0]
    cut = tempfile.TemporaryFile()
    cut.write(kept)
    cut.seek(0)
    os.dup2(cut.fileno(), 0)
if service == "postgres" or command[:1] == ["psql"]:
    # The connection comes from the PG* variables: drop the container's own
    # host, user and database names.
    argv, i = [], 0
    while i < len(command):
        if command[i] in ("-h", "-U", "-d"):
            i += 2
            continue
        if command[i] != "trustedoss":
            argv.append(command[i])
        i += 1
    os.execvpe(argv[0], argv, env)
env["WORKSPACE_HOST_PATH"] = os.environ["FAKE_WORKSPACE"]
env["SECURITY_CHECK_STORAGE_PATH"] = os.environ["FAKE_SECURITY_CHECKS"]
if command[0] == "sh":
    os.execvpe("sh", command, env)
if command[:2] == ["alembic", "current"]:
    print("0120 (head)")
sys.exit(0)
"""


# The images run GNU tar. bsdtar (macOS) pads gzip output written to a pipe
# with zeros, which gzip -t reports as trailing garbage, so on such a host the
# compressing step is moved into gzip, the way GNU tar's output comes out.
BSDTAR_SHIM = """#!/bin/bash
set -o pipefail
args=()
compress=0
for a in "$@"; do
  if [ "$a" = "-czf" ]; then compress=1; args+=("-cf"); else args+=("$a"); fi
done
if [ $compress -eq 1 ]; then /usr/bin/tar "${args[@]}" | gzip -c; else exec /usr/bin/tar "$@"; fi
"""


def _services(compose_file: str) -> list[str]:
    """The service names a compose file in this repository really has."""
    return list(yaml.safe_load((REPO_ROOT / compose_file).read_text())["services"])


def _host_tar_is_gnu() -> bool:
    version = subprocess.run(["tar", "--version"], capture_output=True, text=True, timeout=10)
    return "GNU tar" in version.stdout


def _pg_client_dir() -> Path:
    found = shutil.which("pg_dump")
    if not found or not shutil.which("psql"):
        pytest.skip("pg_dump/psql not on PATH: the script round trip needs postgresql-client")
    return Path(found).parent


def _psql(env: dict[str, str], database: str, sql: str) -> str:
    result = subprocess.run(
        ["psql", "-v", "ON_ERROR_STOP=1", "-d", database, "-tAc", sql],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


@pytest.fixture
def server_env() -> dict[str, str]:
    url = make_url(require_database_url())
    pg_dir = _pg_client_dir()
    return {
        "PATH": f"{pg_dir}:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": os.environ.get("HOME", "/tmp"),
        "PGHOST": url.host or "localhost",
        "PGPORT": str(url.port or 5432),
        "PGUSER": url.username or "",
        "PGPASSWORD": url.password or "",
        "PGGSSENCMODE": "disable",
        "PGMAINTDB": url.database or "postgres",
    }


@pytest.fixture
def scratch_databases(server_env: dict[str, str]) -> Iterator[list[str]]:
    """Two throwaway databases: the install that is backed up and the empty
    one it is restored into. A restore replays DROP statements, so it never
    goes near the database the rest of the suite uses."""
    names = [f"restore_script_{uuid.uuid4().hex[:10]}" for _ in range(2)]
    for name in names:
        _psql(server_env, server_env["PGMAINTDB"], f'CREATE DATABASE "{name}"')
    yield names
    for name in names:
        _psql(server_env, server_env["PGMAINTDB"], f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


class Install:
    """A directory that looks like a compose install to the scripts."""

    def __init__(self, root: Path, database: str, server_env: dict[str, str]) -> None:
        self.root = root
        self.database = database
        self.workspace = root / "volumes" / "workspace"
        self.log = root / "compose-calls.jsonl"
        (root / "scripts" / "lib").mkdir(parents=True)
        for name in ("backup.sh", "restore.sh"):
            shutil.copy(SCRIPTS / name, root / "scripts" / name)
        for lib in (SCRIPTS / "lib").iterdir():
            shutil.copy(lib, root / "scripts" / "lib" / lib.name)
        (root / "docker-compose.yml").write_text("services: {}\n")
        # Where .env.example points WORKSPACE_HOST_PATH. Nothing mounts it:
        # compose keeps the workspace in a named volume.
        (root / ".env").write_text(
            f"WORKSPACE_HOST_PATH={root / 'host' / 'workspace'}\nPOSTGRES_PASSWORD={PASSWORD}\n"
        )
        self.workspace.mkdir(parents=True)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        fake = bin_dir / "docker-compose"
        fake.write_text(FAKE_COMPOSE.format(python=sys.executable))
        fake.chmod(0o755)
        # `docker inspect` of the backend's health, after the start.
        docker = bin_dir / "docker"
        # `docker ps` finds what an earlier restore left, by its label: -q what
        # still runs, -aq what ended too. `docker rm` takes it away.
        docker.write_text(
            "#!/bin/sh\n"
            f"echo \"$*\" >>'{root}/docker-calls'\n"
            'case "$1 $2" in\n'
            "  inspect*) echo healthy ;;\n"
            '  "ps -q") echo "$FAKE_RUNNING_PSQL" ;;\n'
            f"  'ps -aq') [ -e '{root}/removed' ] || echo \"$FAKE_LEFT_PSQL\" ;;\n"
            f"  rm*) : >'{root}/removed' ;;\n"
            "esac\n"
        )
        docker.chmod(0o755)
        if not _host_tar_is_gnu():
            shim = bin_dir / "tar"
            shim.write_text(BSDTAR_SHIM)
            shim.chmod(0o755)
        self.env = {
            **server_env,
            "PATH": f"{bin_dir}:{server_env['PATH']}",
            "PGDATABASE": database,
            "FAKE_COMPOSE_LOG": str(self.log),
            "FAKE_BACKEND_DIR": str(REPO_ROOT / "apps" / "backend"),
            "FAKE_LEFT_PSQL": "",
            "FAKE_RUNNING_PSQL": "",
            "FAKE_SERVICES": " ".join(_services("docker-compose.yml")),
            "FAKE_DOT_ENV_PASSWORD": PASSWORD,
            "FAKE_SERVER_PGPASSWORD": server_env.get("PGPASSWORD", ""),
            # The images run Linux tar; keep macOS tar from adding ._ members.
            "COPYFILE_DISABLE": "1",
            "FAKE_WORKSPACE": str(self.workspace),
            "FAKE_SECURITY_CHECKS": str(root / "volumes" / "security-checks-absent"),
        }

    def run(self, script: str, *args: str, **extra_env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(self.root / "scripts" / script), *args],
            cwd=self.root,
            env={**self.env, **extra_env},
            capture_output=True,
            text=True,
            timeout=180,
        )

    def calls(self) -> list[dict[str, list[str]]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def sql(self, statement: str) -> str:
        return _psql(self.env, self.database, statement)


@pytest.fixture
def installs(
    tmp_path: Path, scratch_databases: list[str], server_env: dict[str, str]
) -> tuple[Install, Install]:
    source = Install(tmp_path / "source", scratch_databases[0], server_env)
    target = Install(tmp_path / "target", scratch_databases[1], server_env)
    return source, target


def _backup(install: Install, dest: Path) -> Path:
    result = install.run("backup.sh", "--no-prune", BACKUP_DIR=str(dest))
    assert result.returncode == 0, result.stdout + result.stderr
    return dest


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _rewrite_checksum(backup: Path, artifact: str) -> None:
    manifest = json.loads((backup / "manifest.json").read_text())
    manifest["checksums"][artifact] = _sha256(backup / artifact)
    (backup / "manifest.json").write_text(json.dumps(manifest))


def _seed(install: Install) -> None:
    install.sql("CREATE TABLE restore_probe (note text)")
    install.sql("INSERT INTO restore_probe VALUES ('from-backup')")
    scan = install.workspace / "scan-1" / "source"
    scan.mkdir(parents=True)
    (scan / "main.c").write_text("int main(void) { return 0; }\n")
    (install.workspace / "scan-1" / "scan.log").write_text("cloned\n")


def test_workspace_files_come_back_on_an_empty_install(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "one")

    manifest = json.loads((backup / "manifest.json").read_text())
    assert manifest["has_workspace"] is True, (
        "backup.sh recorded no workspace: it looked on the host instead of in "
        "the volume compose mounts at /workspace"
    )
    assert "workspace.tar.gz" in manifest["checksums"]

    # The target is a fresh install: an empty volume and a database with
    # nothing in it, plus a leftover scan the restore must remove.
    (target.workspace / "stale-scan").mkdir()
    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr

    restored = target.workspace / "scan-1" / "source" / "main.c"
    assert (
        restored.read_text() == "int main(void) { return 0; }\n"
    ), "the workspace file did not come back into the target's volume"
    assert (target.workspace / "scan-1" / "scan.log").read_text() == "cloned\n"
    assert not (target.workspace / "stale-scan").exists()
    assert target.sql("SELECT note FROM restore_probe") == "from-backup"


def test_a_backup_from_before_the_fix_still_restores(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """Older backups were tarred from the host path, so their one top-level
    directory is named after that path, and their manifest may carry no
    checksums. Their contents still go into the volume."""
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "legacy")
    (backup / "workspace.tar.gz").unlink(missing_ok=True)
    with tarfile.open(backup / "workspace.tar.gz", "w:gz") as tf:
        body = b"legacy layout\n"
        info = tarfile.TarInfo("trustedoss-workspace/scan-9/notes.txt")
        info.size = len(body)
        tf.addfile(info, io.BytesIO(body))
    manifest = json.loads((backup / "manifest.json").read_text())
    del manifest["checksums"]
    (backup / "manifest.json").write_text(json.dumps(manifest))

    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr
    assert (target.workspace / "scan-9" / "notes.txt").read_text() == "legacy layout\n"
    assert "records no checksums" in result.stdout


def test_a_dump_that_fails_part_way_leaves_the_database_as_it_was(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """The dump's checksum matches, so only psql can catch this one: it drops
    the table and then hits an error. Without ON_ERROR_STOP and a single
    transaction, the drop stayed committed and the script said it succeeded."""
    source, _ = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "broken")
    source.sql("INSERT INTO restore_probe VALUES ('after-backup')")

    sql = gzip.decompress((backup / "postgres.sql.gz").read_bytes()).decode()
    cut = sql.index("CREATE TABLE public.restore_probe")
    assert "DROP TABLE IF EXISTS public.restore_probe" in sql[:cut]
    (backup / "postgres.sql.gz").write_bytes(
        gzip.compress((sql[:cut] + "CREATE TABLE broken (;\n" + sql[cut:]).encode())
    )
    _rewrite_checksum(backup, "postgres.sql.gz")

    result = source.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0, "a dump that failed was reported as restored"
    assert "rolled back" in result.stderr
    assert source.sql("SELECT string_agg(note, ',' ORDER BY note) FROM restore_probe") == (
        "after-backup,from-backup"
    ), "the failed restore changed the database"


@pytest.fixture
def runtime_role(
    installs: tuple[Install, Install], scratch_databases: list[str], server_env: dict[str, str]
) -> Iterator[str]:
    """Both installs with separate database roles, as install.sh writes them."""
    role = f"restore_app_{uuid.uuid4().hex[:8]}"
    main = server_env["PGMAINTDB"]
    _psql(server_env, main, f"CREATE ROLE {role} NOLOGIN")
    for install in installs:
        with (install.root / ".env").open("a") as env:
            env.write(
                f"POSTGRES_APP_USER={role}\n"
                "AUTO_MIGRATE=false\n"
                "DATABASE_URL_OWNER=postgresql+asyncpg://trustedoss:o@postgres:5432/trustedoss\n"
                f"DATABASE_URL_APP=postgresql+asyncpg://{role}:a@postgres:5432/trustedoss\n"
            )
    yield role
    for database in scratch_databases:
        _psql(server_env, database, f"DROP OWNED BY {role}")
    _psql(server_env, main, f"DROP ROLE {role}")


def _strip_privileges(backup: Path) -> None:
    """What the admin screen's and the daily backup hold (--no-privileges)."""
    dump = backup / "postgres.sql.gz"
    lines = gzip.decompress(dump.read_bytes()).decode().splitlines(keepends=True)
    kept = [ln for ln in lines if not ln.startswith(("GRANT ", "REVOKE "))]
    assert len(kept) < len(lines), "the dump held no privileges to begin with"
    dump.write_bytes(gzip.compress("".join(kept).encode()))
    _rewrite_checksum(backup, "postgres.sql.gz")


def _rights(install: Install, role: str, table: str) -> list[str]:
    return [
        right
        for right in ("SELECT", "INSERT", "UPDATE", "DELETE")
        if install.sql(f"SELECT has_table_privilege('{role}', '{table}', '{right}')") == "t"
    ]


def test_the_runtime_role_keeps_its_rights_after_a_dump_without_privileges(
    installs: tuple[Install, Install], tmp_path: Path, runtime_role: str
) -> None:
    source, _ = installs
    _seed(source)
    source.sql("CREATE TABLE restore_read_only (id int)")
    source.sql(f"GRANT SELECT, INSERT, UPDATE, DELETE ON restore_probe TO {runtime_role}")
    source.sql(f"GRANT SELECT ON restore_read_only TO {runtime_role}")
    # As migration 0014 does: a table made later may be read and added to.
    source.sql(f"ALTER DEFAULT PRIVILEGES GRANT SELECT, INSERT ON TABLES TO {runtime_role}")
    backup = _backup(source, tmp_path / "backups" / "screen")
    _strip_privileges(backup)
    result = source.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr
    assert _rights(source, runtime_role, "restore_probe") == [
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
    ]
    assert _rights(source, runtime_role, "restore_read_only") == ["SELECT"]
    ups = [c["argv"] for c in source.calls() if c["argv"][0] == "up"]
    assert ups == [["up", "-d", "postgres", "redis", "backend"], ["up", "-d"]]


def test_a_restore_gives_no_right_the_backup_does_not_name(
    installs: tuple[Install, Install], tmp_path: Path, runtime_role: str
) -> None:
    """The default privileges would add INSERT to a table that is read only."""
    source, _ = installs
    _seed(source)
    source.sql("CREATE TABLE restore_read_only (id int)")
    source.sql(f"GRANT SELECT, INSERT, UPDATE, DELETE ON restore_probe TO {runtime_role}")
    source.sql(f"GRANT SELECT ON restore_read_only TO {runtime_role}")
    source.sql(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public"
        f" GRANT SELECT, INSERT ON TABLES TO {runtime_role}"
    )
    defaults = "SELECT string_agg(defaclacl::text, ' ' ORDER BY defaclobjtype) FROM pg_default_acl"
    before = source.sql(defaults)
    backup = _backup(source, tmp_path / "backups" / "script")
    result = source.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr
    assert _rights(source, runtime_role, "restore_probe") == [
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
    ]
    assert _rights(source, runtime_role, "restore_read_only") == ["SELECT"]
    assert source.sql(defaults) == before


def test_an_interrupted_restore_keeps_the_rows_and_the_rights(
    installs: tuple[Install, Install], tmp_path: Path, runtime_role: str
) -> None:
    """Killed before the rights were given back: the database has what it had,
    so running the restore again still works."""
    source, _ = installs
    _seed(source)
    source.sql(f"GRANT SELECT, INSERT, UPDATE, DELETE ON restore_probe TO {runtime_role}")
    backup = _backup(source, tmp_path / "backups" / "screen")
    _strip_privileges(backup)
    source.sql("CREATE TABLE made_after_the_backup (id int)")
    source.sql(f"GRANT SELECT, UPDATE ON made_after_the_backup TO {runtime_role}")
    held = "SELECT relacl::text FROM pg_class WHERE relname = 'restore_probe'"
    before = (source.sql("SELECT count(*) FROM restore_probe"), source.sql(held))
    source.sql("DELETE FROM restore_probe")

    source.run("restore.sh", "--confirm", str(backup), FAKE_CUT_BEFORE="REVOKE ALL ON ALL TABLES")
    assert (source.sql("SELECT count(*) FROM restore_probe"), source.sql(held)) == ("0", before[1])

    again = source.run("restore.sh", "--confirm", str(backup))
    assert again.returncode == 0, again.stdout + again.stderr
    assert source.sql("SELECT count(*) FROM restore_probe") == before[0]
    assert len(_rights(source, runtime_role, "restore_probe")) == 4


_PSQL_WAITS = (
    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
    "AND application_name = 'bomlens-portal-restore'"
)


@pytest.mark.parametrize("whole_group", [False, True])
def test_a_restore_that_is_killed_while_psql_is_behind_commits_nothing(
    installs: tuple[Install, Install], tmp_path: Path, whole_group: bool
) -> None:
    """The dump is in the pipe and psql waits for a lock when the script is
    killed, alone or with everything it started but psql."""
    source, _ = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups with a space" / "killed")
    source.sql("INSERT INTO restore_probe VALUES ('after-backup')")
    before = source.sql("SELECT count(*) FROM restore_probe")

    reader = subprocess.Popen(
        ["psql", "-tA", "-d", source.database],
        env=source.env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert reader.stdin is not None and reader.stdout is not None
    reader.stdin.write("BEGIN;\nSELECT 'held' FROM restore_probe LIMIT 1;\n")
    reader.stdin.flush()
    while reader.stdout.readline().strip() != "held":
        assert reader.poll() is None
    script = subprocess.Popen(
        ["bash", str(source.root / "scripts" / "restore.sh"), "--confirm", str(backup)],
        cwd=source.root,
        env=source.env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        for _ in range(300):
            if source.sql(f"{_PSQL_WAITS} AND wait_event_type = 'Lock'") == "1":
                break
            assert script.poll() is None, "the restore ended by itself"
            time.sleep(0.1)
        else:
            pytest.fail("psql never waited for the lock")
        time.sleep(1)  # the script has written what it is going to write
        if whole_group:
            # psql is in a container, which a signal to the terminal's group misses.
            listed = subprocess.run(
                ["ps", "-A", "-o", "pid=,pgid=,comm="], capture_output=True, text=True, check=True
            ).stdout
            for pid, group, name in (line.split(None, 2) for line in listed.splitlines()):
                if int(group) == script.pid and "psql" not in name:
                    os.kill(int(pid), signal.SIGKILL)
        else:
            script.kill()
        script.wait(timeout=30)
    finally:
        reader.stdin.write("COMMIT;\n")
        reader.stdin.close()
        reader.wait(timeout=30)
        for _ in range(300):
            if source.sql(_PSQL_WAITS) == "0":
                break
            time.sleep(0.1)
    assert source.sql(_PSQL_WAITS) == "0", "psql still runs"
    assert source.sql("SELECT count(*) FROM restore_probe") == before


def test_the_psql_an_earlier_restore_left_is_removed_first(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    source, _ = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "again")
    result = source.run("restore.sh", "--confirm", str(backup), FAKE_LEFT_PSQL="left-one")
    assert result.returncode == 0, result.stdout + result.stderr
    calls = (source.root / "docker-calls").read_text().splitlines()
    assert f"ps -aq --filter label=bomlens-portal.restore={source.root.resolve()}" in calls
    assert "rm left-one" in calls


def test_a_second_restore_is_refused_while_one_runs(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """Neither the running restore nor the application is touched."""
    source, _ = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "second")
    result = source.run(
        "restore.sh",
        "--confirm",
        str(backup),
        FAKE_RUNNING_PSQL="still-running",
        FAKE_LEFT_PSQL="still-running",
    )
    assert result.returncode != 0
    assert "another restore" in result.stderr and "still-running" in result.stderr
    assert not (source.root / "removed").exists()
    assert not [c for c in source.calls() if c["argv"][0] in ("stop", "rm")]


def test_a_terminal_that_is_held_up_does_not_undo_the_restore(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """Its output is not read for longer than any wait of the script."""
    source, _ = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "held")
    source.sql("INSERT INTO restore_probe VALUES ('after-backup')")
    dump = backup / "postgres.sql.gz"
    noise = "SELECT repeat('x', 1000);\n" * 400
    dump.write_bytes(gzip.compress(noise.encode() + gzip.decompress(dump.read_bytes())))
    _rewrite_checksum(backup, "postgres.sql.gz")
    script = subprocess.Popen(
        ["bash", str(source.root / "scripts" / "restore.sh"), "--confirm", str(backup)],
        cwd=source.root,
        env=source.env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    time.sleep(25)
    assert script.poll() is None, "the output was not held up"
    said = script.communicate(timeout=60)[0]
    assert script.returncode == 0, said[-2000:]
    assert source.sql("SELECT string_agg(note, ',') FROM restore_probe") == "from-backup"


def test_a_psql_that_fails_after_the_commit_is_not_called_rolled_back(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    source, _ = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "unknown")
    psql = source.root / "bin" / "psql"
    psql.write_text(
        "#!/bin/bash\n"
        f"'{shutil.which('psql')}' \"$@\" || exit\n"
        '[[ "$*" != *ON_ERROR_STOP=1* ]] || exit 2\n'
    )
    psql.chmod(0o755)
    result = source.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0
    assert "not known whether" in result.stderr
    assert "rolled back" not in result.stderr


def test_a_dump_that_stops_reading_part_way_is_rolled_back(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """The file reads to its end when it is checked and not when it is replayed."""
    source, _ = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "stops")
    source.sql("INSERT INTO restore_probe VALUES ('after-backup')")
    gunzip = source.root / "bin" / "gunzip"
    gunzip.write_text(
        "#!/bin/bash\n"
        f"real='{shutil.which('gunzip')}'\n"
        # After the application was stopped, the only one left is the replay.
        'if grep -q \'"stop"\' "$FAKE_COMPOSE_LOG"; then\n'
        '  "$real" "$@" | sed "/^from-backup/q"\n'
        "  exit 1\n"
        "fi\n"
        'exec "$real" "$@"\n'
    )
    gunzip.chmod(0o755)
    result = source.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0
    assert "rolled back" in result.stderr
    assert source.sql("SELECT string_agg(note, ',' ORDER BY note) FROM restore_probe") == (
        "after-backup,from-backup"
    )


def test_a_table_the_backup_does_not_have_is_named_and_skipped(
    installs: tuple[Install, Install], tmp_path: Path, runtime_role: str
) -> None:
    source, _ = installs
    _seed(source)
    source.sql(f"GRANT SELECT, UPDATE ON restore_probe TO {runtime_role}")
    backup = _backup(source, tmp_path / "backups" / "screen")
    _strip_privileges(backup)
    source.sql("CREATE TABLE gone (id int)")
    source.sql(f"GRANT SELECT ON gone TO {runtime_role}")
    dump = backup / "postgres.sql.gz"
    sql = gzip.decompress(dump.read_bytes()).decode()
    head, sep, tail = sql.partition("CREATE TABLE")
    dump.write_bytes(gzip.compress((head + "DROP TABLE public.gone;\n" + sep + tail).encode()))
    _rewrite_checksum(backup, "postgres.sql.gz")
    result = source.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "not in this backup, skipped" in result.stderr
    assert _rights(source, runtime_role, "restore_probe") == ["SELECT", "UPDATE"]


@pytest.mark.parametrize("why", ["owner", "auto-migrate"])
def test_what_the_start_would_need_is_checked_before_anything_stops(
    installs: tuple[Install, Install], tmp_path: Path, runtime_role: str, why: str
) -> None:
    source, _ = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "screen")
    extra = {"FAKE_OWNER_CHECK": "the owner cannot sign in"} if why == "owner" else {}
    if why == "auto-migrate":
        with (source.root / ".env").open("a") as env:
            env.write("AUTO_MIGRATE=true\n")
    result = source.run("restore.sh", "--confirm", str(backup), **extra)
    assert result.returncode != 0
    assert "nothing was restored" in result.stderr
    assert [c for c in source.calls() if c["argv"][0] in ("stop", "rm", "up")] == []


def test_privileges_that_were_read_only_in_part_are_not_used(
    installs: tuple[Install, Install], tmp_path: Path, runtime_role: str
) -> None:
    source, _ = installs
    _seed(source)
    source.sql(f"GRANT SELECT, UPDATE ON restore_probe TO {runtime_role}")
    backup = _backup(source, tmp_path / "backups" / "screen")
    _strip_privileges(backup)
    result = source.run("restore.sh", "--confirm", str(backup), FAKE_SCHEMA_DUMP_FAILS=runtime_role)
    assert result.returncode != 0
    assert "could not be read" in result.stderr, result.stdout + result.stderr
    assert [c for c in source.calls() if c["argv"][0] in ("stop", "rm", "up")] == []


@pytest.mark.parametrize("in_backup", [True, False], ids=["backup", "database"])
@pytest.mark.parametrize("right", ["UPDATE", "DELETE", "TRUNCATE"])
def test_a_runtime_role_that_may_rewrite_the_audit_log_is_not_started(
    installs: tuple[Install, Install],
    tmp_path: Path,
    runtime_role: str,
    right: str,
    in_backup: bool,
) -> None:
    source, _ = installs
    _seed(source)
    source.sql(f"GRANT SELECT, UPDATE ON restore_probe TO {runtime_role}")
    source.sql("CREATE TABLE audit_logs (id int)")
    source.sql(f"GRANT SELECT, {right} ON audit_logs TO {runtime_role}")
    backup = _backup(source, tmp_path / "backups" / "screen")
    if not in_backup:
        _strip_privileges(backup)

    result = source.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0
    assert "could change the audit log" in result.stderr, result.stdout + result.stderr
    assert "rolled back" in result.stderr
    assert [c for c in source.calls() if c["argv"][0] == "up"] == []


def test_a_runtime_role_name_that_is_no_name_is_refused(
    installs: tuple[Install, Install], tmp_path: Path, runtime_role: str
) -> None:
    source, _ = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "screen")
    with (source.root / ".env").open("a") as env:
        env.write("POSTGRES_APP_USER='x;--'\n")
    result = source.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0
    assert "illegal POSTGRES_APP_USER" in result.stderr


def test_a_dump_without_privileges_is_refused_where_there_are_none_to_keep(
    installs: tuple[Install, Install], tmp_path: Path, runtime_role: str
) -> None:
    source, target = installs
    _seed(source)
    source.sql(f"GRANT SELECT, UPDATE ON restore_probe TO {runtime_role}")
    backup = _backup(source, tmp_path / "backups" / "screen")
    _strip_privileges(backup)

    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0
    assert "Nothing was restored" in result.stderr, result.stdout + result.stderr
    assert [c for c in target.calls() if c["argv"][0] in ("stop", "rm", "up")] == []


@pytest.mark.parametrize("keep_checksums", [True, False], ids=["checksummed", "no-checksums"])
def test_a_truncated_dump_is_refused_before_anything_stops(
    installs: tuple[Install, Install], tmp_path: Path, keep_checksums: bool
) -> None:
    source, _ = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "truncated")
    source.sql("INSERT INTO restore_probe VALUES ('after-backup')")
    dump = backup / "postgres.sql.gz"
    dump.write_bytes(dump.read_bytes()[: dump.stat().st_size // 2])
    if not keep_checksums:
        manifest = json.loads((backup / "manifest.json").read_text())
        del manifest["checksums"]
        (backup / "manifest.json").write_text(json.dumps(manifest))
    calls_before = len(source.calls())

    result = source.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0
    assert source.calls()[calls_before:] == [], "the restore stopped or touched the stack first"
    assert source.sql("SELECT count(*) FROM restore_probe") == "2"
    expected = (
        "checksum mismatch on postgres.sql.gz" if keep_checksums else "postgres.sql.gz is damaged"
    )
    assert expected in result.stderr, result.stdout + result.stderr


@pytest.mark.parametrize("keep_checksums", [True, False], ids=["checksummed", "no-checksums"])
@pytest.mark.parametrize(
    "last_row",
    ["second-row", "-- PostgreSQL database dump complete"],
    ids=["plain-row", "row-reading-like-the-closing-line"],
)
def test_a_dump_cut_at_a_line_boundary_is_refused_before_anything_stops(
    installs: tuple[Install, Install], tmp_path: Path, keep_checksums: bool, last_row: str
) -> None:
    """pg_dump stopped part way through a COPY while the backup was taken. The
    file is a valid gzip and, when checksummed after that, it matches. psql
    would end the COPY at the cut and commit the rows before it, so only the
    block pg_dump writes when it finishes tells this dump from a whole one,
    even when the last row kept reads like the middle line of that block."""
    source, _ = installs
    _seed(source)
    source.sql(f"INSERT INTO restore_probe VALUES ('{last_row}')")
    backup = _backup(source, tmp_path / "backups" / "cut-at-a-line")
    source.sql("INSERT INTO restore_probe VALUES ('after-backup')")

    sql = gzip.decompress((backup / "postgres.sql.gz").read_bytes()).decode()
    copy = sql.index("COPY public.restore_probe")
    last_row_end = sql.index(f"\n{last_row}\n", copy) + len(last_row) + 2
    (backup / "postgres.sql.gz").write_bytes(gzip.compress(sql[:last_row_end].encode()))
    if keep_checksums:
        _rewrite_checksum(backup, "postgres.sql.gz")
    else:
        manifest = json.loads((backup / "manifest.json").read_text())
        del manifest["checksums"]
        (backup / "manifest.json").write_text(json.dumps(manifest))
    calls_before = len(source.calls())

    result = source.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0, "a dump cut short was restored"
    assert source.calls()[calls_before:] == [], "the restore stopped or touched the stack first"
    assert source.sql("SELECT count(*) FROM restore_probe") == "3"
    assert "are not pg_dump's closing block" in result.stderr, result.stdout + result.stderr


def test_the_override_file_is_applied_to_every_call(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    source, target = installs
    for install in installs:
        (install.root / "docker-compose.override.yml").write_text("services: {}\n")
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "override")
    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr

    calls = source.calls() + target.calls()
    wrong = [
        c for c in calls if c["files"] != ["docker-compose.yml", "docker-compose.override.yml"]
    ]
    assert wrong == [], f"calls without the override file: {wrong}"
    # Every kind of call the two scripts make was seen, so none escaped the check.
    assert {c["argv"][0] for c in target.calls()} >= {"stop", "rm", "exec", "run", "up"}


def test_the_dump_is_replayed_by_the_worker_image_with_the_password_in_the_environment(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """In-app backups come from the worker image's pg_dump, which starts a dump
    with `\\restrict`; psql in the postgres image is older and refuses it. The
    password must not show on a command line."""
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "worker-psql")
    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr

    psql_calls = [c["argv"] for c in target.calls() if "psql" in c["argv"]]
    worker_psql = ["run", "--rm", "--no-deps", "-T", "-e", "PGPASSWORD", "worker-security-check"]
    connection = ["-h", "postgres", "-U", "trustedoss", "-d", "trustedoss"]
    assert psql_calls[0] == [*worker_psql, "psql", *connection, "-tAc", "select 1"], psql_calls
    replays = psql_calls[1:]
    # The last one records the restore in the audit log. The seeded database has
    # no schema revision to record.
    assert replays[1:] == [
        [
            *worker_psql,
            *("psql", "-v", "ON_ERROR_STOP=1", "-v", "name=worker-psql", "-v", "revision="),
            *connection,
        ]
    ], replays
    assert replays[:1] == [
        [
            "run",
            "--rm",
            "--no-deps",
            "-T",
            "-e",
            "PGPASSWORD",
            "-e",
            "PGAPPNAME=bomlens-portal-restore",
            "--label",
            f"bomlens-portal.restore={target.root}",
            "worker-security-check",
            "psql",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            "postgres",
            "-U",
            "trustedoss",
            "-d",
            "trustedoss",
        ]
    ], replays
    assert PASSWORD not in json.dumps(target.calls())
    assert PASSWORD not in result.stdout + result.stderr


def _migrate(install: Install, revision: str) -> None:
    """Give the install the schema a release had, with the migrations it ran."""
    url = make_url(require_database_url()).set(database=install.database)
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", revision],
        cwd=REPO_ROOT / "apps" / "backend",
        env={
            **os.environ,
            "DATABASE_URL": url.render_as_string(hide_password=False),
            "DATABASE_URL_APP": "",
        },
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("schema", ["0002", "head"])
def test_a_restore_is_recorded_as_one_from_the_app_is(
    installs: tuple[Install, Install], tmp_path: Path, schema: str
) -> None:
    """Without the row, System health reports the automatic backup as overdue
    from the restore until the next one. 0002 is the first schema with an
    audit log; the restore writes before the backend migrates it."""
    source, target = installs
    _migrate(source, schema)
    # A directory name is data, not SQL.
    backup = _backup(source, tmp_path / "backups" / "it's; one")
    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "restore recorded in the audit log" in result.stdout
    revision = _head_revision() if schema == "head" else schema

    row = target.sql(
        "SELECT row_to_json(r) FROM (SELECT target_table, target_id, action, diff, actor_user_id,"
        " created_at > now() - interval '5 minutes' AS recent FROM audit_logs"
        " WHERE action = 'backup.restored') r"
    )
    assert json.loads(row) == {
        "target_table": "backups",
        "target_id": "it's; one",
        "action": "backup.restored",
        "diff": {"revision_before": revision, "revision_after": revision},
        "actor_user_id": None,
        "recent": True,
    }


def test_a_restore_that_cannot_be_recorded_is_still_a_restore(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """The seeded database has no audit log at all."""
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "no-audit-log")
    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "could not be recorded in the audit log" in result.stdout
    assert "Restore complete" in result.stdout
    assert ["up", "-d"] in [call["argv"][:2] for call in target.calls()]
    assert target.sql("SELECT note FROM restore_probe") == "from-backup"


INFRASTRUCTURE = {"traefik", "postgres", "redis", "docker-socket-proxy"}


@pytest.mark.parametrize(
    ("services", "worker"),
    [
        pytest.param(_services("docker-compose.yml"), "worker-security-check", id="production"),
        pytest.param(_services("docker-compose.dev.yml"), "celery-worker", id="development"),
        pytest.param(
            [*_services("docker-compose.dev.yml"), "worker-engine"],
            "celery-worker",
            id="development-with-engine",
        ),
        pytest.param(
            [s for s in _services("docker-compose.yml") if s not in ("worker-engine", "frontend")],
            "worker-security-check",
            id="trimmed",
        ),
    ],
)
def test_restore_stops_every_service_that_writes_whatever_the_compose_file_has(
    installs: tuple[Install, Install], tmp_path: Path, services: list[str], worker: str
) -> None:
    """docker-compose stops nothing when one name is unknown to it, so a fixed
    list left the application running through the replay."""
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "services")
    result = target.run("restore.sh", "--confirm", str(backup), FAKE_SERVICES=" ".join(services))
    assert result.returncode == 0, result.stdout + result.stderr
    assert target.sql("SELECT note FROM restore_probe") == "from-backup"

    calls = [c["argv"] for c in target.calls()]
    # The last stop is the one docker-compose accepted.
    stop = max(i for i, argv in enumerate(calls) if argv[0] == "stop")
    [removal] = [i for i, argv in enumerate(calls) if argv[0] == "rm"]
    [replay] = [
        i for i, argv in enumerate(calls) if "PGAPPNAME=bomlens-portal-restore" in argv
    ]
    assert worker in calls[replay]
    [audit] = [
        i
        for i, argv in enumerate(calls)
        if "ON_ERROR_STOP=1" in argv and "PGAPPNAME=bomlens-portal-restore" not in argv
    ]
    assert worker in calls[audit]
    assert replay < audit < min(i for i, argv in enumerate(calls) if argv[0] == "up")
    assert set(calls[stop][1:]) == set(services) - INFRASTRUCTURE
    assert calls[removal] == ["rm", "-f", *calls[stop][1:]]
    assert stop < removal < replay


@pytest.mark.parametrize(
    ("extra_env", "message"),
    [
        pytest.param(
            {"FAKE_STOP_ERROR": "Cannot connect to the Docker daemon"},
            "Cannot connect to the Docker daemon",
            id="stop-fails",
        ),
        pytest.param(
            # docker-compose 1.29 reports a stop that Docker refused and exits 0.
            {"FAKE_CONTAINERS_LEFT": "3f2a9c\n77b01d\n"},
            "still there, so nothing was restored: 3f2a9c 77b01d. Remove them",
            id="stop-exits-0-and-the-container-stays",
        ),
        pytest.param(
            {"FAKE_PS_EXIT": "1"},
            "could not say whether the application stopped",
            id="ps-fails",
        ),
        pytest.param(
            {"FAKE_SERVICES": "postgres redis backend"},
            "neither worker-security-check nor celery-worker",
            id="no-worker",
        ),
    ],
)
def test_nothing_is_replayed_unless_the_application_stopped(
    installs: tuple[Install, Install], tmp_path: Path, extra_env: dict[str, str], message: str
) -> None:
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "not-stopped")
    result = target.run("restore.sh", "--confirm", str(backup), **extra_env)
    assert result.returncode != 0, "the restore went ahead"
    assert message in result.stderr, result.stdout + result.stderr
    assert "application stopped" not in result.stdout
    calls = [c["argv"] for c in target.calls()]
    assert not [a for a in calls if "ON_ERROR_STOP=1" in a or a[0] == "up"], calls
    if "FAKE_SERVICES" in extra_env:
        assert not [a for a in calls if a[0] in ("stop", "rm")], calls


def test_a_stale_owner_password_is_refused_before_the_stack_is_touched(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """The owner password was changed in postgres with ALTER ROLE and not in
    .env: the restore has to find out while the application still runs."""
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "stale-password")
    env_file = target.root / ".env"
    env_file.write_text(env_file.read_text().replace(PASSWORD, "an-old-password"))
    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0, "a restore with a stale password went ahead"
    touched = [c["argv"] for c in target.calls() if "select 1" not in c["argv"]]
    assert touched == [], "the restore stopped or touched the stack first"
    assert "POSTGRES_PASSWORD from .env" in result.stderr, result.stdout + result.stderr
    assert "password authentication failed" in result.stderr, result.stdout + result.stderr


def test_restore_refuses_to_start_without_the_owner_password(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "no-password")
    env_file = target.root / ".env"
    env_file.write_text(env_file.read_text().replace(f"POSTGRES_PASSWORD={PASSWORD}\n", ""))
    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0
    assert target.calls() == [], "the restore stopped or touched the stack first"
    assert "POSTGRES_PASSWORD is not set" in result.stderr, result.stdout + result.stderr


def test_the_backup_leaves_out_a_running_scans_registry_files(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    source, _ = installs
    _seed(source)
    scan = source.workspace / "scan-1"
    kept = ["source/app/.registry/x", "source/bomlens/tmp-1/x", "bomlens/out/x"]
    for name in [*kept, ".registry/settings.xml", "bomlens/tmp-1-stage1/gradle.properties"]:
        (scan / name).parent.mkdir(parents=True, exist_ok=True)
        (scan / name).write_text("x")
    backup = _backup(source, tmp_path / "backups" / "registry")

    with tarfile.open(backup / "workspace.tar.gz") as tf:
        names = {n.removeprefix("workspace/scan-1/") for n in tf.getnames()}
    assert set(kept) <= names
    assert [n for n in names if n.startswith((".registry", "bomlens/tmp-"))] == []


def test_the_backup_leaves_out_git_and_is_readable_by_the_owner_only(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """A scan in flight keeps its clone token in .git/config, and upgrade.sh
    takes this backup before the broker is drained."""
    source, _ = installs
    _seed(source)
    git = source.workspace / "scan-1" / "source" / ".git"
    git.mkdir()
    (git / "config").write_text("url = https://oauth2:glpat-secret@example.invalid/x.git\n")
    backup = _backup(source, tmp_path / "backups" / "private")

    with tarfile.open(backup / "workspace.tar.gz") as tf:
        names = tf.getnames()
    assert "workspace/scan-1/source/main.c" in names
    assert [n for n in names if ".git" in n.split("/")] == [], "the archive holds a .git entry"
    for path in [backup, *backup.iterdir()]:
        mode = path.stat().st_mode & 0o777
        assert mode & 0o077 == 0, f"{path.name} is readable by others: {oct(mode)}"


def _member(name: str, kind: bytes = tarfile.REGTYPE, link: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = link
    info.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644
    return info


def _write_workspace(backup: Path, members: list[tarfile.TarInfo]) -> None:
    with tarfile.open(backup / "workspace.tar.gz", "w:gz") as tf:
        for info in members:
            body = b"x\n" if info.type == tarfile.REGTYPE else b""
            info.size = len(body)
            tf.addfile(info, io.BytesIO(body) if body else None)
    _rewrite_checksum(backup, "workspace.tar.gz")


def _drop_workspace_checksum(backup: Path) -> None:
    manifest = json.loads((backup / "manifest.json").read_text())
    del manifest["checksums"]["workspace.tar.gz"]
    (backup / "manifest.json").write_text(json.dumps(manifest))


def _remove_workspace_archive(backup: Path) -> None:
    (backup / "workspace.tar.gz").unlink()


def _remove_archive_and_its_checksum(backup: Path) -> None:
    _remove_workspace_archive(backup)
    _drop_workspace_checksum(backup)


REFUSED_BACKUPS = {
    "parent-path": (
        lambda b: _write_workspace(b, [_member("workspace/a"), _member("workspace/../x")]),
        "outside the workspace",
    ),
    "absolute-path": (
        lambda b: _write_workspace(b, [_member("workspace/a"), _member("/etc/x")]),
        "outside the workspace",
    ),
    "two-top-directories": (
        lambda b: _write_workspace(b, [_member("workspace/a"), _member("other/b")]),
        "single workspace directory",
    ),
    "hardlink": (
        lambda b: _write_workspace(
            b, [_member("workspace/a"), _member("workspace/b", tarfile.LNKTYPE, "workspace/a")]
        ),
        "hard link",
    ),
    "escaping-symlink": (
        lambda b: _write_workspace(
            b, [_member("workspace/a"), _member("workspace/s/l", tarfile.SYMTYPE, "../../x")]
        ),
        "symlink that points outside",
    ),
    "absolute-symlink": (
        lambda b: _write_workspace(
            b, [_member("workspace/a"), _member("workspace/l", tarfile.SYMTYPE, "/etc")]
        ),
        "symlink that points outside",
    ),
    "entry-below-a-symlink": (
        # Each link resolves inside the workspace by its name alone, but l is
        # written through d (which is the workspace itself), two levels up.
        lambda b: _write_workspace(
            b,
            [
                _member("workspace/a/b/c", tarfile.DIRTYPE),
                _member("workspace/a/b/c/d", tarfile.SYMTYPE, "../../.."),
                _member("workspace/a/b/c/d/l", tarfile.SYMTYPE, "../../x"),
            ],
        ),
        "below a symlink",
    ),
    "missing-checksum-entry": (_drop_workspace_checksum, "no checksum recorded"),
    "recorded-archive-missing": (_remove_workspace_archive, "records workspace.tar.gz"),
    "has-workspace-archive-missing": (
        _remove_archive_and_its_checksum,
        "records workspace.tar.gz",
    ),
}


@pytest.mark.parametrize("case", sorted(REFUSED_BACKUPS))
def test_a_backup_it_cannot_trust_is_refused_before_anything_stops(
    installs: tuple[Install, Install], tmp_path: Path, case: str
) -> None:
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / case)
    damage, reason = REFUSED_BACKUPS[case]
    damage(backup)

    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0, result.stdout
    assert target.calls() == [], "restore.sh reached docker-compose first"
    assert reason in result.stdout + result.stderr, result.stdout + result.stderr


def test_links_inside_the_workspace_still_restore(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """Source trees carry relative symlinks (node_modules/.bin); refusing
    every symlink with `..` in it would refuse real workspaces.

    Clearing set-user-ID bits is checked in upgrade-uat, not here: tar run as
    an ordinary user (GNU tar and bsdtar alike) drops those bits itself, so an
    assertion here would pass with the clearing removed. The script's tar
    runs as root in the container, where they are kept."""
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "links")
    tool = _member("workspace/scan-1/pkg/cli.js")
    _write_workspace(
        backup,
        [
            _member("workspace/scan-1", tarfile.DIRTYPE),
            _member("workspace/scan-1/pkg", tarfile.DIRTYPE),
            tool,
            _member("workspace/scan-1/bin", tarfile.DIRTYPE),
            _member("workspace/scan-1/bin/cli", tarfile.SYMTYPE, "../pkg/cli.js"),
        ],
    )
    (target.workspace / "old-scan").mkdir()

    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr
    link = target.workspace / "scan-1" / "bin" / "cli"
    assert os.readlink(link) == "../pkg/cli.js"
    assert link.resolve() == (target.workspace / "scan-1" / "pkg" / "cli.js").resolve()
    assert not (target.workspace / "old-scan").exists()
    assert not (target.workspace / ".restore-staging").exists()


def test_a_failed_workspace_extraction_leaves_the_workspace_and_says_so(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "extract-fails")
    (target.workspace / "kept-scan").mkdir()
    # The checks pass; the extraction itself then fails, as a full disk would.
    shim = target.root / "bin" / "tar"
    real = shutil.which("tar", path=target.env["PATH"])
    if shim.exists():  # the bsdtar shim: keep it under the failing one
        real = str(shim.rename(target.root / "bin" / "tar-inner"))
    shim.write_text(
        "#!/bin/sh\n"
        'case " $* " in *" -xzf "*) echo "tar: write error" >&2; exit 2;; esac\n'
        f'exec {real} "$@"\n'
    )
    shim.chmod(0o755)

    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0
    assert "the database is restored, but the workspace is not" in result.stderr
    assert (target.workspace / "kept-scan").is_dir(), "the old workspace was removed"
    assert not (target.workspace / ".restore-staging").exists()
    assert target.sql("SELECT note FROM restore_probe") == "from-backup"


def _head_revision() -> str:
    from core.readiness import known_revisions

    return max(known_revisions())


def _edit_manifest(backup: Path, **changes: str | None) -> None:
    manifest = json.loads((backup / "manifest.json").read_text())
    for key, value in changes.items():
        if value is None:
            manifest.pop(key, None)
        else:
            manifest[key] = value
    (backup / "manifest.json").write_text(json.dumps(manifest))


def test_a_backup_names_its_release_and_schema_and_a_newer_one_is_refused(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    """In the order an operator meets them: make a backup, restore one made
    before the manifest named a release, restore a new one, and be refused one
    from a newer release with nothing stopped or changed."""
    source, target = installs
    head = _head_revision()
    _seed(source)
    source.sql("CREATE TABLE alembic_version (version_num text)")
    source.sql(f"INSERT INTO alembic_version VALUES ('{head}')")
    made = source.run(
        "backup.sh",
        "--no-prune",
        BACKUP_DIR=str(tmp_path / "backups" / "new"),
        TRUSTEDOSS_VERSION="1.2.3",
    )
    assert made.returncode == 0, made.stdout + made.stderr
    backup = tmp_path / "backups" / "new"
    manifest = json.loads((backup / "manifest.json").read_text())
    assert (manifest["alembic_head"], manifest["portal_version"]) == (head, "1.2.3")

    old = tmp_path / "backups" / "old"
    shutil.copytree(backup, old)
    _edit_manifest(old, alembic_head=None, portal_version=None)
    result = target.run("restore.sh", "--confirm", str(old))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "does not record its database schema version" in result.stdout
    assert target.sql("SELECT note FROM restore_probe") == "from-backup"

    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"schema {head} is known to this release" in result.stdout
    assert "does not record the release" not in result.stdout

    # A backup from before the release was recorded, and one from a run that
    # could not read the schema: both restore, and each says what is missing.
    _edit_manifest(old, alembic_head=head)
    result = target.run("restore.sh", "--confirm", str(old))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "does not record the release" in result.stdout
    _edit_manifest(old, alembic_head="")
    result = target.run("restore.sh", "--confirm", str(old))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "does not record its database schema version" in result.stdout

    target.sql("UPDATE restore_probe SET note = 'since-then'")
    _edit_manifest(backup, alembic_head="9999", portal_version="99.0.0")
    before = len(target.calls())
    result = target.run("restore.sh", "--confirm", str(backup))
    assert result.returncode != 0
    assert "schema 9999 (release 99.0.0)" in result.stderr
    assert f"its newest is {head}" in result.stderr
    assert not [c for c in target.calls()[before:] if c["argv"][0] in ("stop", "rm", "up")]
    assert target.sql("SELECT note FROM restore_probe") == "since-then"


def test_a_schema_list_that_cannot_be_read_stops_before_anything(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "one")
    _edit_manifest(backup, alembic_head="0001")

    result = target.run("restore.sh", "--confirm", str(backup), FAKE_REVISIONS_FAIL="1")

    assert result.returncode != 0
    assert "could not be read" in result.stderr
    assert not [c for c in target.calls() if c["argv"][0] in ("stop", "rm", "up")]


@pytest.mark.parametrize(
    "release", ["0.31.1 (custom)", "release/0.31", "9" * 70], ids=["spaces", "slash", "long"]
)
def test_a_release_that_is_not_one_does_not_stop_a_restore(
    installs: tuple[Install, Install], tmp_path: Path, release: str
) -> None:
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "one")
    _edit_manifest(backup, alembic_head=_head_revision(), portal_version=release)

    result = target.run("restore.sh", "--confirm", str(backup))

    assert result.returncode == 0, result.stdout + result.stderr
    assert "does not record the release" in result.stdout
    assert target.sql("SELECT note FROM restore_probe") == "from-backup"


@pytest.mark.parametrize(
    "schema",
    [9999, "01 45", "0145\n0001", "9" * 70, "-0145", ["0145"]],
    ids=["number", "space", "two-lines", "long", "dash", "list"],
)
def test_a_schema_that_is_not_one_is_refused_before_anything(
    installs: tuple[Install, Install], tmp_path: Path, schema: object
) -> None:
    source, target = installs
    _seed(source)
    backup = _backup(source, tmp_path / "backups" / "one")
    manifest = json.loads((backup / "manifest.json").read_text())
    (backup / "manifest.json").write_text(json.dumps(manifest | {"alembic_head": schema}))

    result = target.run("restore.sh", "--confirm", str(backup))

    assert result.returncode != 0
    assert "invalid alembic_head" in result.stderr
    assert not [c for c in target.calls() if c["argv"][0] in ("stop", "rm", "up")]


def test_a_database_with_two_revisions_is_recorded_as_unknown(
    installs: tuple[Install, Install], tmp_path: Path
) -> None:
    source, _ = installs
    _seed(source)
    source.sql("CREATE TABLE alembic_version (version_num text)")
    source.sql("INSERT INTO alembic_version VALUES ('0144'), ('0145')")

    backup = _backup(source, tmp_path / "backups" / "one")

    assert json.loads((backup / "manifest.json").read_text())["alembic_head"] == "unknown"
