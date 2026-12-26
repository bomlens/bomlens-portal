# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/lib/mounted_files.sh: host files that a container has to read.

The stand-in ``docker-compose`` runs the script meant for the container in this
shell, on directories under the test's own, so the permission bits decide.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
BASH = shutil.which("bash")

pytestmark = [
    pytest.mark.skipif(BASH is None, reason="bash is not installed"),
    pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file"),
]

SINGLE = "DATABASE_URL=postgresql+asyncpg://trustedoss:o@postgres:5432/trustedoss\n"
SPLIT = SINGLE + (
    "DATABASE_URL_APP=postgresql+asyncpg://trustedoss_app:a@postgres:5432/trustedoss\n"
)
FIRST_START = "Success. You can now start the database server using:\n"
SKIPPED = "Database directory appears to contain a database; Skipping initialization\n"
DONE = "PostgreSQL init process complete; ready for start up.\n"

FAKE_COMPOSE = """#!{python}
import os, subprocess, sys
root = {root!r}
args = sys.argv[1:]
open(root + "/calls", "a").write(" ".join(args[:1]) + "\\n")
sub = args.pop(0)
if sub == "logs":
    print(open(root + "/log").read())
    sys.exit(0)
if os.path.exists(root + "/broken"):
    sys.exit("Cannot connect to the Docker daemon")
entrypoint = []
while args[0].startswith("-"):
    opt = args.pop(0)
    if opt in ("--user", "--entrypoint"):
        value = args.pop(0)
        entrypoint = [value] if opt == "--entrypoint" else entrypoint
args.pop(0)
command = entrypoint + args
for inside, host in (("/docker-entrypoint-initdb.d", "/initdb"),
                     ("/etc/bomlens-portal/registry", "/registry"), ("/cosign", "/cosign")):
    command = [a.replace(inside, root + host) for a in command]
os.environ.update(POSTGRES_USER="trustedoss", POSTGRES_DB="trustedoss")
done = subprocess.run(command, stdout=subprocess.PIPE, text=True)
print(done.stdout.replace(root + "/initdb", "/docker-entrypoint-initdb.d"), end="")
sys.exit(done.returncode)
"""


class _Install:
    def __init__(self, root: Path) -> None:
        self.root = root
        shutil.copytree(REPO_ROOT / "scripts" / "lib", root / "lib")
        for name in ("initdb", "registry", "cosign", "bin"):
            (root / name).mkdir()
        self.setup = root / "initdb" / "10-trustedoss-app-role.sh"
        self.setup.write_text("true\n")
        (root / "registry" / ".gitkeep").touch()
        self.env(SINGLE)
        (root / "log").write_text(FIRST_START + DONE)
        self.roles("1")
        for name, body in {
            "docker-compose": FAKE_COMPOSE.format(python=sys.executable, root=str(root)),
            "pg_isready": "#!/bin/sh\n",
        }.items():
            self._program(name, body)

    def _program(self, name: str, body: str) -> None:
        path = self.root / "bin" / name
        path.write_text(body)
        path.chmod(0o755)

    def roles(self, count: str) -> None:
        # Reads the query, and answers for the role install.sh made only.
        self._program(
            "psql",
            '#!/bin/sh\ncat >/dev/null\ncase "$*" in *r=trustedoss_app*) echo '
            f"{count} ;; *) echo 0 ;; esac\n",
        )

    def env(self, text: str) -> None:
        (self.root / ".env").write_text(
            f"REGISTRY_CONFIG_HOST_PATH={self.root}/registry\n"
            f"COSIGN_KEYS_HOST_PATH={self.root}/cosign\n" + text
        )

    def run(self, call: str) -> tuple[int, str]:
        assert BASH is not None
        done = subprocess.run(  # noqa: S603 - fixed argv, test only
            [BASH, "-euo", "pipefail", "-c", f"source lib/mounted_files.sh; {call}"],
            cwd=self.root,
            env={
                "PATH": f"{self.root}/bin:{os.environ['PATH']}",
                "FIRST_START_POLL_SECONDS": "0",
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
        return done.returncode, done.stdout + done.stderr


@pytest.fixture
def install(tmp_path: Path) -> _Install:
    return _Install(tmp_path)


CHECK = "check_mounted_files docker-compose"


def test_a_readable_installation_passes_without_a_word(install: _Install) -> None:
    assert install.run(CHECK) == (0, "")


def test_an_unreadable_setup_file_is_named_with_its_command(install: _Install) -> None:
    install.setup.chmod(0o000)
    code, said = install.run(CHECK)
    assert code == 1
    assert "chmod o+rx scripts/postgres-init.sh" in said
    assert install.setup.stat().st_mode & 0o777 == 0, "the script changed the permission"


def test_a_setup_file_of_an_override_is_named_too(install: _Install) -> None:
    extra = install.root / "initdb" / "20-extra.sql"
    extra.write_text("")
    extra.chmod(0o000)
    code, said = install.run(CHECK)
    assert code == 1
    assert "20-extra.sql" in said
    assert "scripts/postgres-init.sh" not in said


@pytest.mark.parametrize("in_use", [True, False])
def test_the_signing_key_is_checked_when_it_is_in_use(install: _Install, in_use: bool) -> None:
    key = install.root / "cosign" / "cosign.key"
    key.write_text("k")
    key.chmod(0o000)
    install.env(
        SINGLE + ("COSIGN_KEY_PATH=/cosign/cosign.key\n" if in_use else "COSIGN_KEY_PATH=\n")
    )
    code, said = install.run(CHECK)
    assert code == int(in_use)
    assert ("chgrp 1000" in said) is in_use
    assert "o+r" not in said, "a private key must not be opened to everyone"


@pytest.mark.parametrize("name", [".npmrc", "settings.xml", None])
def test_registry_files_are_checked_once_there_are_any(install: _Install, name: str | None) -> None:
    if name:
        (install.root / "registry" / name).write_text("token")
        (install.root / "registry" / name).chmod(0o000)
    (install.root / "registry" / ".gitkeep").chmod(0o000)
    code, said = install.run(CHECK)
    assert code == int(name is not None)
    assert ("chgrp 1000" in said) is (name is not None)
    assert "o+r" not in said
    assert "-R" not in said, "a whole directory must not change hands"


def test_only_the_unreadable_secrets_are_named_and_quoted(install: _Install) -> None:
    registry = install.root / "it's ours"
    registry.mkdir()
    for name in ("settings.xml", "pip.conf"):
        (install.root / "registry" / name).write_text("token")
        (registry / name).write_text("token")
    (install.root / "registry" / "pip.conf").chmod(0o000)
    install.env(SINGLE + f"REGISTRY_CONFIG_HOST_PATH={registry}\n")
    code, said = install.run(CHECK)
    assert code == 1
    assert "settings.xml" not in said
    (command,) = [line for line in said.splitlines() if "sudo chgrp" in line]
    assert BASH is not None
    words = subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, "-c", "sudo() { printf '%s\\n' \"$@\"; }; " + command],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    assert words == [
        "chgrp",
        "1000",
        f"{registry}/pip.conf",
        "chmod",
        "g+r",
        f"{registry}/pip.conf",
    ]


def test_a_setup_file_that_cannot_be_looked_at_is_reported(install: _Install) -> None:
    (install.root / "initdb" / "20-gone.sql").symlink_to(install.root / "nowhere")
    code, said = install.run(CHECK)
    assert code == 1
    assert "20-gone.sql" in said


@pytest.mark.parametrize("app_password", ["", "p'w"])
@pytest.mark.parametrize("sourced", [True, False])
def test_the_setup_script_does_the_same_run_or_sourced(
    install: _Install, sourced: bool, app_password: str
) -> None:
    """Without its executable bit the image sources it into its own start script."""
    script = REPO_ROOT / "scripts" / "postgres-init.sh"
    install._program("psql", f"#!/bin/sh\ncat >/dev/null\necho made >>'{install.root}/made'\n")
    assert BASH is not None
    done = subprocess.run(  # noqa: S603 - fixed argv, test only
        [
            BASH,
            "-Eeo",
            "pipefail",
            "-c",
            f"{'.' if sourced else 'bash'} '{script}'; echo \"went on $UNSET_VARIABLE\"",
        ],
        env={
            "PATH": f"{install.root}/bin:{os.environ['PATH']}",
            "POSTGRES_USER": "trustedoss",
            "POSTGRES_DB": "trustedoss",
            "POSTGRES_APP_PASSWORD": app_password,
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.returncode == 0, done.stderr
    assert "went on" in done.stdout, "the image's start script ended here"
    assert (install.root / "made").exists() is bool(app_password)


def test_a_percent_encoded_role_is_compared_decoded(install: _Install) -> None:
    install.env(SPLIT.replace("trustedoss_app:", "trustedoss%5Fapp:"))
    assert install.run("check_runtime_role docker-compose") == (0, "")
    install.env(
        SINGLE + SINGLE.replace("DATABASE_URL=", "DATABASE_URL_APP=").replace("//t", "//%74")
    )
    assert install.run("is_role_separated") == (1, "")


def test_a_check_that_cannot_run_is_not_a_pass(install: _Install) -> None:
    (install.root / "broken").touch()
    code, said = install.run(CHECK)
    assert code == 1
    assert "Cannot connect to the Docker daemon" in said


@pytest.mark.parametrize("readable", [True, False])
def test_a_missing_runtime_role_stops_the_script_with_the_way_out(
    install: _Install, readable: bool
) -> None:
    install.env(SPLIT)
    install.roles("0")
    if not readable:
        install.setup.chmod(0o000)
    for call in ("check_runtime_role docker-compose", "check_first_start 0 docker-compose"):
        code, said = install.run(call)
        assert code == 1
        assert "trustedoss_app, which the portal signs in as, does not exist" in said
        assert "exec -T postgres bash /docker-entrypoint-initdb.d/10-trustedoss-app-role.sh" in said
        assert ("chmod o+rx scripts/postgres-init.sh" in said) is not readable
        assert " down" not in said and "volume" not in said, "the data must not be deleted"


def test_the_role_is_asked_for_only_where_compose_runs_the_database(install: _Install) -> None:
    install.roles("0")
    assert install.run("check_runtime_role docker-compose") == (0, "")
    install.env(SPLIT.replace("@postgres:", "@db.example.com:"))
    assert install.run("check_runtime_role docker-compose") == (0, "")


@pytest.mark.parametrize(
    ("fresh", "log", "code"),
    [
        ("1", FIRST_START + SKIPPED, 1),
        ("1", FIRST_START + DONE, 0),
        ("1", FIRST_START + DONE + SKIPPED, 0),  # restarted later
        ("1", SKIPPED, 0),  # a new container on an existing database
        ("0", FIRST_START + SKIPPED, 0),  # an earlier run, reported then
    ],
)
def test_a_first_start_that_did_not_finish_is_not_a_success(
    install: _Install, fresh: str, log: str, code: int
) -> None:
    (install.root / "log").write_text(log)
    assert install.run(f"check_first_start {fresh} docker-compose")[0] == code


def test_a_database_that_never_answers_is_reported(install: _Install) -> None:
    install._program("pg_isready", "#!/bin/sh\nexit 2\n")
    code, said = install.run("check_first_start 1 docker-compose")
    assert code == 1
    assert "PostgreSQL does not answer" in said


def test_install_checks_before_the_first_container_starts() -> None:
    text = (REPO_ROOT / "scripts" / "install.sh").read_text()
    order = ["\ncheck_mounted_files $DC", "up -d postgres redis backend\n", "\ncheck_first_start "]
    at = [text.index(step) for step in order]
    assert at == sorted(at)
