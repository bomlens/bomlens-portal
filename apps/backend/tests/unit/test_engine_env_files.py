# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Env files of the engine's containers that a killed worker left behind."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest
from bomlens_runner.docker import DockerBackend, DockerCli, DockerOptions
from celery.signals import worker_ready

from tasks import bomlens_engine_reaper as reaper


@pytest.fixture
def folder(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    return tmp_path


def _file(path: Path, age: float = 700) -> Path:
    path.write_text("A=1\n", encoding="utf-8")
    os.utime(path, (time.time() - age,) * 2)
    return path


def test_only_old_env_files_go(folder: Path) -> None:
    old = _file(folder / "bomlens-env-old")
    # `docker create` can still be reading this one.
    used = _file(folder / "bomlens-env-new", age=500)
    other = _file(folder / "cosign-old")
    assert reaper.remove_env_files() == 1
    assert not old.exists() and used.exists() and other.exists()


def test_a_link_or_a_folder_of_that_name_stays(folder: Path) -> None:
    target = _file(folder / "somebody-elses")
    link = folder / "bomlens-env-link"
    link.symlink_to(target)
    os.utime(link, (0, 0), follow_symlinks=False)
    held = folder / "bomlens-env-folder"
    held.mkdir()
    os.utime(held, (0, 0))
    assert reaper.remove_env_files() == 0
    assert target.exists() and link.is_symlink() and held.is_dir()


def test_another_users_file_stays(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    theirs = _file(folder / "bomlens-env-theirs")
    user = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: user + 1)
    assert reaper.remove_env_files() == 0
    assert theirs.exists()


def test_one_that_cannot_be_removed_does_not_keep_the_others(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in "abc":
        _file(folder / f"bomlens-env-{name}")
    unlink = os.unlink

    def refuse(path: str, **options: Any) -> None:
        if path.endswith("-b"):
            raise PermissionError
        if path.endswith("-c"):
            unlink(path)  # the run that made it was faster
        unlink(path, **options)

    monkeypatch.setattr(os, "unlink", refuse)
    assert reaper.remove_env_files() == 1
    assert [path.name for path in folder.iterdir()] == ["bomlens-env-b"]


def test_no_folder_is_no_error(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(folder / "gone"))
    assert reaper.remove_env_files() == 0


def test_the_runner_makes_them_where_and_as_the_sweep_looks(folder: Path) -> None:
    """What the runner package does, not what this repository says of it."""
    seen: list[Path] = []

    class Cli(DockerCli):  # type: ignore[misc]
        def run(self, argv: list[str], timeout: float) -> subprocess.CompletedProcess[bytes]:
            seen.append(Path(argv[argv.index("--env-file") + 1]))
            assert seen[0].exists()
            # Less than the age at which the sweep takes a file for left behind.
            assert timeout <= reaper._ENV_FILE_MAX_AGE_SECONDS / 2
            return subprocess.CompletedProcess(argv, 0, b"", b"")

    backend = DockerBackend(DockerOptions(volume_strategy="bind", workspace="/w"), cli=Cli())
    backend._create(["image:1"], {"A": "1"}, "image:1")
    (path,) = seen
    assert path.parent == folder and path.name.startswith(reaper._ENV_FILE_PREFIX)
    assert not path.exists()


def test_a_starting_worker_and_the_reaper_both_look(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _file(folder / "bomlens-env-start")
    receivers = [ref() for _, ref in worker_ready.receivers]
    assert reaper._on_worker_ready in receivers
    reaper._on_worker_ready(sender=None)
    assert list(folder.iterdir()) == []

    _file(folder / "bomlens-env-later")
    monkeypatch.setattr(reaper, "reap_engine_containers", dict)
    monkeypatch.setattr(reaper, "remove_legacy_containers", lambda: 0)
    monkeypatch.setattr(reaper, "reclaim_registry_copies", lambda: 0)
    assert reaper.bomlens_engine_reaper_task()["env_files_removed"] == 1
