# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""How ``PR_COMMENT_REPOSITORIES`` is read, matched and reported."""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from services.comment_repositories import (
    ENV_VAR,
    comment_repositories,
    comment_repository_warnings,
    is_allowed,
)

GROUP = uuid.uuid4()
PARENT = uuid.uuid4()
OTHER = uuid.uuid4()
TOKENS = ("GITHUB_TOKEN", "TRUSTEDOSS_GITHUB_TOKEN", "GITLAB_TOKEN", "TRUSTEDOSS_GITLAB_TOKEN")


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (ENV_VAR, *TOKENS):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")


def _allowed(provider: str, repo: str) -> bool:
    entries, _ = comment_repositories()
    return is_allowed(
        entries,
        provider=provider,
        repo_full_name=repo,
        group_id=GROUP,
        group_path=[PARENT, GROUP],
    )


@pytest.mark.parametrize(
    ("entry", "provider", "repo", "allowed"),
    [
        ("github:acme/app", "github", "acme/app", True),
        ("github:acme", "github", "acme/app", True),
        ("GitHub:Acme/App", "github", "acme/app", True),
        ("github:acme/app", "github", "ACME/App", True),
        ("gitlab:platform", "gitlab", "platform/team/sub/app", True),
        ("gitlab:platform/team", "gitlab", "platform/team/sub/app", True),
        ("gitlab:platform/team/sub/app", "gitlab", "platform/team/sub/app", True),
        # Whole segments: a shared beginning is not enough.
        ("github:acme", "github", "acme-evil/app", False),
        ("github:acme/app", "github", "acme/app-two", False),
        ("gitlab:platform/team", "gitlab", "platform/team-two/app", False),
        ("gitlab:platform/team", "gitlab", "platform/app", False),
        ("gitlab:team", "gitlab", "platform/team/app", False),
        # The other code host has its own repositories.
        ("github:acme/app", "gitlab", "acme/app", False),
        ("gitlab:acme", "github", "acme/app", False),
        # Not the same path once written differently.
        ("github:acme/app", "github", "acme/app.git", False),
        ("gitlab:platform/team", "gitlab", "platform%2Fteam/app", False),
    ],
)
def test_an_entry_covers_its_repository_and_what_is_under_it(
    monkeypatch: pytest.MonkeyPatch, entry: str, provider: str, repo: str, allowed: bool
) -> None:
    for group in (str(GROUP), "*"):
        monkeypatch.setenv(ENV_VAR, f"{entry}={group}")
        assert comment_repositories()[1] == []
        assert _allowed(provider, repo) is allowed


@pytest.mark.parametrize(
    ("group", "cascade", "allowed"),
    [
        (GROUP, "true", True),
        (PARENT, "true", True),
        (OTHER, "true", False),
        (GROUP, "false", True),
        (PARENT, "false", False),
        ("*", "false", True),
    ],
)
def test_the_group_is_the_projects_own_or_one_above_it(
    monkeypatch: pytest.MonkeyPatch, group: uuid.UUID | str, cascade: str, allowed: bool
) -> None:
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", cascade)
    monkeypatch.setenv(ENV_VAR, f"github:acme/app={group}")
    assert _allowed("github", "acme/app") is allowed


@pytest.mark.parametrize("value", ["", " ", ",", " , ,"])
def test_no_entry_allows_nothing(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(ENV_VAR, value)
    assert comment_repositories() == ([], [])
    assert not _allowed("github", "acme/app")


@pytest.mark.parametrize(
    "entry",
    [
        "*",
        "*=*",
        "github:*=*",
        "github:=*",
        "github=*",
        "github:/=*",
        "github:acme/*=*",
        "github:*/app=*",
        "github:acme/=*",
        "github:/acme=*",
        "github:acme//app=*",
        "github:acme/..=*",
        "github:acme/app/more=*",
        "github:acme/app.git=*",
        "github:acme%2Fapp=*",
        "github:https://github.com/acme/app=*",
        "github.com/acme/app=*",
        "acme/app=*",
        "bitbucket:acme/app=*",
        "gitlab:" + "/".join("abcdefghi") + "=*",
        "github:acme/app",
        "github:acme/app=",
        "github:acme/app=**",
        "github:acme/app=platform",
        f"github:acme/app={GROUP}=*",
        f"github:acme/app=*{GROUP}",
        f"github:acme/app={GROUP} {OTHER}",
    ],
)
def test_an_entry_that_cannot_be_read_allows_nothing(
    monkeypatch: pytest.MonkeyPatch, entry: str
) -> None:
    monkeypatch.setenv(ENV_VAR, f"gitlab:elsewhere=*,,{entry}")
    entries, unreadable = comment_repositories()
    assert [e.path for e in entries] == ["elsewhere"]
    assert unreadable == [3]
    for provider in ("github", "gitlab"):
        assert not _allowed(provider, "acme/app")


def test_the_warnings_give_positions_and_no_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_VAR, "github:hunter2,github:acme=*,hunter3=*")
    (warning,) = comment_repository_warnings()
    assert "position 1, 3 " in warning
    assert "hunter" not in warning
    assert "acme" not in warning


@pytest.mark.parametrize("name", TOKENS)
def test_a_token_without_an_entry_is_pointed_out(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    assert comment_repository_warnings() == []
    monkeypatch.setenv(name, "hunter2")
    (warning,) = comment_repository_warnings()
    assert name in warning and ENV_VAR in warning
    assert "hunter2" not in warning
    own, other = ("github", "gitlab") if "GITHUB" in name else ("gitlab", "github")
    assert f"no {own}: repository" in warning
    monkeypatch.setenv(ENV_VAR, f"{own}:acme=*")
    assert comment_repository_warnings() == []
    # Entries of the other host do not serve this token.
    monkeypatch.setenv(ENV_VAR, f"{other}:acme=*")
    assert comment_repository_warnings() == [warning]


def test_each_token_is_judged_on_the_entries_of_its_own_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "hunter2")
    monkeypatch.setenv("GITLAB_TOKEN", "hunter3")
    assert [w.split()[0] for w in comment_repository_warnings()] == ["GITHUB_TOKEN", "GITLAB_TOKEN"]
    monkeypatch.setenv(ENV_VAR, "github:acme=*")
    assert [w.split()[0] for w in comment_repository_warnings()] == ["GITLAB_TOKEN"]
    monkeypatch.setenv(ENV_VAR, "github:acme=*,gitlab:platform=*")
    assert comment_repository_warnings() == []


@pytest.mark.parametrize("quiet", [[], ["--quiet"]])
def test_the_preflight_of_install_and_upgrade_says_so_and_passes(quiet: list[str]) -> None:
    """Both scripts run this command and leave its output on the terminal."""
    root = Path(__file__).resolve().parents[2]
    env = {
        **{k: v for k, v in os.environ.items() if k not in TOKENS},
        "APP_ENV": "dev",
        "GITLAB_TOKEN": "hunter2",
        ENV_VAR: "gitlab:hunter3",
    }
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "scripts.check_config", *quiet],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"warning: {ENV_VAR}: the entry at position 1 is ignored" in result.stderr
    assert f"GITLAB_TOKEN is set and {ENV_VAR} allows no gitlab: repository" in result.stderr
    assert "hunter" not in result.stdout + result.stderr
    for script in ("install.sh", "upgrade.sh"):
        text = (root.parents[1] / "scripts" / script).read_text()
        (line,) = [x for x in text.splitlines() if "python -m scripts.check_config" in x]
        assert line.endswith("backend python -m scripts.check_config; then")
