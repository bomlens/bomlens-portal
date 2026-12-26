# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What scripts/upgrade.sh tells an installation it cannot upgrade directly.

A database older than 0.30.1 is refused whatever IMAGE_TAG says, so the text
has to send the operator to another checkout. It once said ``IMAGE_TAG=0.30.1
bash scripts/upgrade.sh``, which met the same refusal. upgrade-uat follows the
text for real on a dispatch; these run upgrade.sh with a stub docker.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

from scripts import sca_verdict_cutover

REPO_ROOT = Path(__file__).resolve().parents[4]
BASH = shutil.which("bash")
THROUGH = "0.30.2"
MOVE = "python -m scripts.sca_verdict_cutover"

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not installed")


def _upgrade(
    tmp_path: Path, *, revision: str, tag: str, env_lines: str = ""
) -> tuple[int, str, str]:
    """upgrade.sh over a running stack at ``revision`` whose --check exits 1."""
    project = tmp_path / "portal"
    (project / "scripts").mkdir(parents=True)
    shutil.copytree(REPO_ROOT / "scripts" / "lib", project / "scripts" / "lib")
    shutil.copy(REPO_ROOT / "scripts" / "upgrade.sh", project / "scripts" / "upgrade.sh")
    for name in ("docker-compose.yml", ".env.example"):
        shutil.copy(REPO_ROOT / name, project / name)
    (project / ".env").write_text(f"IMAGE_TAG={tag}\n{env_lines}")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "calls.log"
    (bindir / "docker").write_text(
        "#!/bin/sh\n"
        f'echo "docker $*" >> "{log}"\n'
        'case "$*" in\n'
        "  *State.Running*) echo true ;;\n"
        "  *Config.Image*) echo ghcr.io/bomlens/bomlens-portal-backend:0.30.0 ;;\n"
        "esac\n"
    )
    (bindir / "docker-compose").write_text(
        "#!/bin/sh\n"
        f'echo "docker-compose $*" >> "{log}"\n'
        'case "$*" in\n'
        '  *" ps -q "*) echo cid ;;\n'
        "  *to_regclass*) echo t ;;\n"
        f"  *version_num*) echo {revision} ;;\n"
        "  *sca_verdict_cutover*) echo 'pairs_left: 1'; exit 1 ;;\n"
        "esac\n"
    )
    for stub in bindir.iterdir():
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    env = {k: v for k, v in os.environ.items() if k not in ("IMAGE_TAG", "COMPOSE_FILE")}
    env["PATH"] = f"{bindir}:{env['PATH']}"
    assert BASH is not None
    done = subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, str(project / "scripts" / "upgrade.sh")],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    return done.returncode, done.stdout + done.stderr, log.read_text()


@pytest.mark.parametrize("tag", ["0.31.0", "0.30.1", THROUGH])
def test_an_old_schema_is_sent_to_another_checkout(tmp_path: Path, tag: str) -> None:
    """Refused for every IMAGE_TAG, so the text may not offer one as the way."""
    code, out, calls = _upgrade(tmp_path, revision="0115", tag=tag)
    assert code != 0
    assert "schema revision 0115 is older than 0.30.1" in out
    steps = [
        "git fetch --tags",
        f"git checkout v{THROUGH}",
        f"IMAGE_TAG={THROUGH} in .env",
        "bash scripts/upgrade.sh",
        "COMPOSE_FILE=docker-compose.yml:docker-compose.override.yml",
        "WORKER_CPU_LIMIT",
        f"{MOVE} --dry-run",
        "without --dry-run",
        "--finalize",
        "--check",
        "check out this release again",
    ]
    at = [out.index(step) for step in steps]
    assert at == sorted(at), out
    assert not re.search(r"IMAGE_TAG=\S+ bash", out)
    assert " pull" not in calls and " stop" not in calls


OWNER = "DATABASE_URL_OWNER=postgresql+asyncpg://owner:s3cret-a@postgres:5432/db\n"
RUNTIME = "DATABASE_URL_APP=postgresql+asyncpg://{}:s3cret-b@postgres:5432/db\n"
ANCHOR = "upgrade-0-31-0-separate-roles"


@pytest.mark.parametrize(("runtime_user", "told"), [("app", True), ("owner", False)])
def test_separate_roles_are_sent_to_their_own_steps_first(
    tmp_path: Path, runtime_user: str, told: bool
) -> None:
    """0.30.2's upgrade.sh migrates as the runtime role, after it stopped the stack."""
    code, out, _ = _upgrade(
        tmp_path, revision="0115", tag="0.31.0", env_lines=OWNER + RUNTIME.format(runtime_user)
    )
    assert code != 0
    assert "schema revision 0115 is older than 0.30.1" in out
    assert (f"installation/upgrade#{ANCHOR}" in out) is told
    if told:
        assert out.index(ANCHOR) < out.index("bash scripts/upgrade.sh")
    assert "s3cret" not in out


@pytest.mark.parametrize("root", ["docs", "i18n/ko/docusaurus-plugin-content-docs/current"])
def test_the_guide_migrates_as_the_owner_before_the_script(root: str) -> None:
    guide = (REPO_ROOT / "docs-site" / root / "installation/upgrade.md").read_text()
    section = guide.split(f"{{#{ANCHOR}}}\n", 1)[1].split("\n### ", 1)[0]
    steps = [
        "^DATABASE_URL_OWNER=",
        "bash scripts/backup.sh",
        "docker-compose pull",
        "docker-compose stop backend",
        'DATABASE_URL="$owner" docker-compose run --rm --no-deps -T -e DATABASE_URL backend '
        "alembic upgrade head",
        "bash scripts/upgrade.sh\n```",
    ]
    commands = section.split("```bash\n", 1)[1]
    at = [commands.index(step) for step in steps]
    assert at == sorted(at)


@pytest.mark.parametrize("root", ["docs", "i18n/ko/docusaurus-plugin-content-docs/current"])
@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("DATABASE_URL_OWNER={}", "{}"),
        ("DATABASE_URL_OWNER='{}'", "{}"),
        ('DATABASE_URL_OWNER="{}"', "{}"),
        ("DATABASE_URL_OWNER=\nDATABASE_URL={}", "{}"),
        ("DATABASE_URL='{}'", "{}"),
        ("DATABASE_URL_OWNER=old\nDATABASE_URL_OWNER={}", "{}"),
        ("OTHER={}", ""),
    ],
)
def test_the_guide_reads_the_owner_address(
    tmp_path: Path, root: str, line: str, expected: str
) -> None:
    """A quote left in the address makes the migration fail after the stop."""
    address = "postgresql+asyncpg://owner:a%26b=c$d@postgres:5432/db?ssl=disable"
    (tmp_path / ".env").write_text(line.format(address) + "\n")
    guide = (REPO_ROOT / "docs-site" / root / "installation/upgrade.md").read_text()
    section = guide.split(f"{{#{ANCHOR}}}\n", 1)[1]
    lines = section.split("```bash\n", 1)[1].split("\n\n", 1)[0]
    assert BASH is not None
    done = subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, "-c", lines + "\nprintf '%s' \"$owner\" >value"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    value = (tmp_path / "value").read_text() if (tmp_path / "value").exists() else ""
    assert value == expected.format(address), done.stderr
    assert "owner:a" not in done.stdout + done.stderr
    assert ("owner address found" in done.stdout) is bool(expected)


def test_an_unfinished_move_is_finished_where_it_is(tmp_path: Path) -> None:
    code, out, calls = _upgrade(tmp_path, revision="0116", tag="0.31.0")
    assert code != 0
    assert "the SCA verdict cutover is not finished on this installation" in out
    assert f"{MOVE} --dry-run" in out
    assert "git checkout" not in out
    assert " pull" not in calls and " stop" not in calls


def test_every_text_names_the_same_release() -> None:
    migration = next((REPO_ROOT / "apps/backend/alembic/versions").glob("0117_*.py")).read_text()
    assert f"Upgrade to {THROUGH} first" in migration
    assert f"Upgrade to {THROUGH} first" in sca_verdict_cutover.GUIDANCE_OLD
    assert f"IMAGE_TAG={THROUGH}" in (REPO_ROOT / "scripts/restore.sh").read_text()


def test_upgrade_uat_follows_the_text_on_a_dispatch() -> None:
    workflow = yaml.safe_load((REPO_ROOT / ".github/workflows/upgrade-uat.yml").read_text())
    pick = workflow["jobs"]["resolve-from-tag"]["steps"][0]["run"]
    assert f'\\"start\\":\\"0.30.0\\",\\"tag\\":\\"{THROUGH}\\"' in pick
    steps = workflow["jobs"]["upgrade-uat"]["steps"]
    runs = [s.get("run", "") for s in steps]
    stop = next(i for i, r in enumerate(runs) if "required-stop-smoke.sh" in r)
    refused = next(i for i, r in enumerate(runs) if "sca-cutover-smoke.sh refused" in r)
    assert stop < refused
    assert steps[stop]["if"] == "matrix.start != matrix.tag"
