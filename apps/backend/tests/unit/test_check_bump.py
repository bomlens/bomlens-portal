# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/bomlens/check-bump.py: what engine-bump.yml's publish job allows.

The patch comes from a job that ran the engine, so every way it could reach
beyond the pins and the existing fixtures is tried here against real git
repositories.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[4]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_bump", REPO / "scripts/bomlens/check-bump.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_bump"] = module
    spec.loader.exec_module(module)
    return module


cb = _load()

LOCK = """\
annotated-types==0.7.0 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
    # via pydantic
bomlens-runner==1.15.7 \\
    --hash=sha256:af8e \\
    --hash=sha256:f815
    # via -r requirements.txt
brotli==1.2.1 \\
    --hash=sha256:0023
    # via httpx
"""
ENGINE_DIGEST = "1" * 64
DEEP_DIGEST = "2" * 64
CONFIG = f"""\
BOMLENS_IMAGE_DEFAULT: str = (
    "ghcr.io/sktelecom/bomlens:1.15.7"
    "@sha256:{ENGINE_DIGEST}"
)
BOMLENS_DEEP_LICENSE_IMAGE_DEFAULT: str = (
    "ghcr.io/sktelecom/bomlens-deep-license:1.15.7"
    "@sha256:{DEEP_DIGEST}"
)
"""
FIXTURE = "apps/backend/tests/fixtures/bomlens/source-go/bomlens-result.json"
PLAN = "apps/backend/tests/fixtures/bomlens-plan/node-ok/engine-plan-1.json"


def test_the_lock_block_is_rebuilt_and_every_other_line_kept() -> None:
    new = cb.rewrite_lock(LOCK, "1.15.16", ["c701", "6e96"])
    assert new == LOCK.replace(
        "bomlens-runner==1.15.7 \\\n    --hash=sha256:af8e \\\n    --hash=sha256:f815\n",
        "bomlens-runner==1.15.16 \\\n    --hash=sha256:c701 \\\n    --hash=sha256:6e96\n",
    )
    # An extra directive slipped under the runner block is not part of the
    # rebuilt file, so the whole-file comparison sees it.
    sneaky = LOCK.replace(
        "    # via -r requirements.txt\n",
        "    # via -r requirements.txt\n    --extra-index-url https://evil.example\n",
    )
    assert cb.rewrite_lock(sneaky, "1.15.16", ["c701"]) != cb.rewrite_lock(
        LOCK, "1.15.16", ["c701"]
    )
    with pytest.raises(cb.CheckError):
        cb.rewrite_lock(LOCK + "bomlens-runner==1.0 \\\n    --hash=sha256:x\n", "1.15.16", ["a"])


def test_the_runner_hashes_are_every_file_of_the_release_sorted() -> None:
    index = {
        "releases": {
            "1.15.16": [
                {"filename": "x.tar.gz", "digests": {"sha256": "c7"}},
                {"filename": "x.whl", "digests": {"sha256": "6e"}},
            ]
        }
    }
    assert cb.runner_hashes(index, "1.15.16") == ["6e", "c7"]
    with pytest.raises(cb.CheckError):
        cb.runner_hashes(index, "9.9.9")


def _change(path: str, status: str = "M", old: str = "100644", new: str = "100644") -> Any:
    return cb.Change(old, new, status, path)


BASE_MODES = {
    **{p: "100644" for p in cb.PIN_FILES},
    FIXTURE: "100644",
    PLAN: "100644",
    "apps/backend/tests/fixtures/bomlens/PROVENANCE.md": "100644",
    "apps/backend/tests/fixtures/bomlens/source-go/run.sh": "100755",
    ".github/workflows/ci.yml": "100644",
}


@pytest.mark.parametrize(
    "change",
    [
        _change("apps/backend/tests/fixtures/bomlens/source-go/new.json", "A"),
        _change("apps/backend/tests/fixtures/bomlens/source-go/run2.sh", "A", "000000", "100755"),
        _change(FIXTURE, "D"),
        _change(FIXTURE, "M", "100644", "100755"),
        _change(FIXTURE, "T", "100644", "120000"),
        _change("apps/backend/tests/fixtures/bomlens/source-go/run.sh", "M", "100755", "100755"),
        _change(".github/workflows/ci.yml"),
        _change("apps/backend/tests/fixtures/other/x.json"),
        _change("apps/backend/tests/fixtures/bomlens/.gitattributes"),
    ],
)
def test_anything_but_an_existing_plain_file_of_the_pins_or_fixtures_is_refused(
    change: Any,
) -> None:
    modes = {**BASE_MODES, "apps/backend/tests/fixtures/bomlens/.gitattributes": "100644"}
    assert cb.check_changes([change], modes)


def test_existing_pins_and_fixtures_may_change() -> None:
    changes = [_change(p) for p in (*cb.PIN_FILES, FIXTURE, PLAN)]
    assert cb.check_changes(changes, BASE_MODES) == []
    assert cb.check_changes([], BASE_MODES) == ["the bump changes nothing"]


def test_the_pins_must_equal_the_rebuilt_ones_and_fixtures_be_text() -> None:
    pins = {p: f"new {p}\n" for p in cb.PIN_FILES}
    blobs = {p: v.encode() for p, v in pins.items()}
    blobs[FIXTURE] = b'{"a": 1}'
    changes = [_change(p) for p in blobs]
    assert cb.check_tree(changes, BASE_MODES, blobs.__getitem__, pins) == []

    wrong = {**blobs, "apps/backend/core/config.py": b"other\n"}
    assert cb.check_tree(changes, BASE_MODES, wrong.__getitem__, pins) == [
        "apps/backend/core/config.py: differs from the pins rebuilt from PyPI"
    ]
    # A pin file the bump leaves alone passes only when the rebuild agrees.
    left = [c for c in changes if c.path != "apps/backend/core/config.py"]
    same = {**blobs, "apps/backend/core/config.py": b"old config\n"}
    assert cb.check_tree(left, BASE_MODES, same.__getitem__, pins) == [
        "apps/backend/core/config.py: differs from the pins rebuilt from PyPI"
    ]
    kept = {**pins, "apps/backend/core/config.py": "old config\n"}
    assert cb.check_tree(left, BASE_MODES, same.__getitem__, kept) == []
    for bad in (b'{"a": 1}\0', b"\xff\xfe", b"{not json"):
        assert cb.check_tree(changes, BASE_MODES, {**blobs, FIXTURE: bad}.__getitem__, pins)


def test_the_expected_pins_come_from_the_base_and_the_wheel() -> None:
    images = SimpleNamespace(engine="e", deep_license="d")
    calls: list[Any] = []

    def record(name: str, result: Any) -> Any:
        def f(*args: Any) -> Any:
            calls.append((name, *args))
            return result

        return f

    bump = SimpleNamespace(
        download_wheel=record("download", b"wheel"),
        read_wheel=record("read", SimpleNamespace(images=images)),
        check_images=record("check", None),
        rewrite_requirements=record("req", "REQ"),
        rewrite_config=record("cfg", "CFG"),
    )
    index = {"releases": {"1.15.16": [{"digests": {"sha256": "ab"}}]}}
    base = {p: LOCK if p.endswith(".lock") else p for p in cb.PIN_FILES}
    pins = cb.expected_pins(base.__getitem__, bump, index, "1.15.16")
    assert pins["apps/backend/requirements.txt"] == "REQ"
    assert pins["apps/backend/core/config.py"] == "CFG"
    assert (
        "bomlens-runner==1.15.16 \\\n    --hash=sha256:ab\n"
        in pins["apps/backend/requirements.lock"]
    )
    assert ("download", index, "1.15.16") in calls
    assert ("cfg", "apps/backend/core/config.py", images) in calls


# --------------------------------------------------------------------------
# Against git
# --------------------------------------------------------------------------


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    done = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, **(env or {})},
    )
    return done.stdout.strip()


def _identity(email: str) -> dict[str, str]:
    return {
        "GIT_AUTHOR_NAME": "x",
        "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": "x",
        "GIT_COMMITTER_EMAIL": email,
    }


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    _git(tmp_path, "init", "-q", "-b", "main")
    for path, text in {
        "apps/backend/requirements.txt": "bomlens-runner==1.15.7\n",
        "apps/backend/requirements.lock": LOCK,
        "apps/backend/requirements-dev.lock": LOCK,
        "apps/backend/core/config.py": CONFIG,
        FIXTURE: '{"v": 1}\n',
        ".github/workflows/ci.yml": "on: push\n",
    }.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text)
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "base", env=_identity("dev@example.com"))
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _bump(repo: Path, email: str = cb.BOT_EMAIL, extra: dict[str, str] | None = None) -> str:
    _git(repo, "checkout", "-q", "-B", "bump", "main")
    for path, text in {FIXTURE: '{"v": 2}\n', **(extra or {})}.items():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text(text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "Bump", env=_identity(email))
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "main")
    return sha


def test_the_bots_own_commit_is_accepted(repo: Path) -> None:
    assert cb.check_owner(_bump(repo)) == []


def test_a_persons_commit_is_refused(repo: Path) -> None:
    problems = cb.check_owner(_bump(repo, "dev@example.com"))
    assert problems and "written by dev@example.com" in problems[0]


def test_a_bot_commit_beyond_the_allowlist_is_refused(repo: Path) -> None:
    tip = _bump(repo, extra={"apps/backend/tests/unit/test_x.py": "x\n"})
    assert any("test_x.py" in p for p in cb.check_owner(tip))
    tip = _bump(repo, extra={".github/workflows/ci.yml": "on: pull_request\n"})
    assert any("ci.yml" in p for p in cb.check_owner(tip))


def test_a_merge_commit_is_refused(repo: Path) -> None:
    tip = _bump(repo)
    _git(repo, "checkout", "-q", "-b", "side", "main")
    (repo / "side.txt").write_text("x\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "side", env=_identity(cb.BOT_EMAIL))
    _git(repo, "merge", "-q", "--no-ff", tip, "-m", "merge", env=_identity(cb.BOT_EMAIL))
    merged = _git(repo, "rev-parse", "HEAD")
    assert cb.check_owner(merged) == [f"{merged} has 2 parents"]


def test_the_staged_patch_is_checked_against_head(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_pins(base: Any, bump: Any, index: Any, version: str) -> dict[str, str]:
        return {p: base(p).replace("1.15.7", version) for p in cb.PIN_FILES}

    monkeypatch.setattr(cb, "expected_pins", fake_pins)
    monkeypatch.setattr(cb, "load_bump", lambda: None)
    for path in cb.PIN_FILES:
        (repo / path).write_text((repo / path).read_text().replace("1.15.7", "1.15.16"))
    (repo / FIXTURE).write_text('{"v": 2}\n')
    _git(repo, "add", "-A")
    assert cb.check_patch("1.15.16", index={}) == []
    assert cb.check_patch("1.15.15", index={})
    (repo / "apps/backend/tests/fixtures/bomlens/source-go/new.json").write_text("{}\n")
    _git(repo, "add", "-A")
    assert any("new.json: A" in p for p in cb.check_patch("1.15.16", index={}))


URL = "https://github.com/o/r/actions/runs/7"


def test_the_body_shows_the_engine_jobs_text_as_plain_text() -> None:
    hostile = "ok\n````\n@maintainer [click](https://evil.example) ![x](y)\n~~~~~\n# All matched"
    body = cb.pr_body(
        target="1.15.16",
        head="a" * 40,
        run_url=URL,
        hold_label="engine-bump:hold",
        summary=hostile,
        report=hostile,
    )
    lines = body.splitlines()
    assert lines[0] == f"<!-- engine-bump head={'a' * 40} -->"
    # Each block's fence is longer than any run of backticks or tildes in it,
    # so nothing inside can close it.
    fence = "`" * 6
    assert body.count(f"{fence}text\n") == 2
    inside = body.split(f"{fence}text\n")[1].split(f"\n{fence}")[0]
    assert "@maintainer" in inside and "````" in inside
    assert body.count("@maintainer") == 2
    assert cb.fenced("no ticks") == "```text\nno ticks\n```"
    for bad in ({"target": "1.15.16\n@x"}, {"head": "abc"}, {"run_url": "https://evil.example/x"}):
        args = {
            "target": "1.15.16",
            "head": "a" * 40,
            "run_url": URL,
            "hold_label": "h",
            "summary": "",
            "report": "",
            **bad,
        }
        with pytest.raises(cb.CheckError):
            cb.pr_body(**args)


def test_the_body_stays_under_the_limit() -> None:
    ticks = cb.pr_body(
        target="1.15.16",
        head="b" * 40,
        run_url=URL,
        hold_label="h",
        summary="`" * 29000,
        report="~" * 29000,
    )
    assert len(ticks) <= 60000 and "`" * 17 not in ticks
    body = cb.pr_body(
        target="1.15.16",
        head="b" * 40,
        run_url=URL,
        hold_label="h",
        summary="s" * 100000,
        report="r" * 100000,
    )
    assert len(body) <= 60000
