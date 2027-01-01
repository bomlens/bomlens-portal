# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What is read from the engine's review actions. An answer that does not account
for every decision it was given is an error, never "all of them hold"."""

from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from bomlens_runner.errors import BomLensError, EngineWroteNoResult

from integrations.bomlens import engine
from integrations.bomlens.contract import BomLensContractError
from integrations.bomlens.engine import BomLensEngineError
from integrations.bomlens.match_review import ReviewFolders, not_carried, reviewed_sbom

ANSWERS = Path(__file__).resolve().parents[3] / "fixtures" / "bomlens-match-review"


@pytest.fixture
def folders(tmp_path: Path) -> ReviewFolders:
    return ReviewFolders(work=tmp_path, inputs=tmp_path / "inputs")


def _answer(
    monkeypatch: pytest.MonkeyPatch, folders: ReviewFolders, case: str, **changes: Any
) -> dict[str, Any]:
    """Have the engine give a recorded answer, with ``changes`` to its document."""
    asked: dict[str, Any] = {}

    def run_review(*, action: str, work_dir: Path, **given: Any) -> Path:
        asked.update(given, action=action)
        out = work_dir / "out"
        shutil.copytree(ANSWERS / case / action, out)
        if changes:
            manifest = json.loads((out / "bomlens-result.json").read_text())
            [output] = [o for o in manifest["outputs"] if o["role"] == "match-review.carry"]
            path = out / output["path"]
            data = json.dumps({**json.loads(path.read_text()), **changes}).encode()
            path.write_bytes(data)
            output.update(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))
            (out / "bomlens-result.json").write_text(json.dumps(manifest))
        return out

    monkeypatch.setattr(engine, "run_review", run_review)
    return asked


def _missed(index: Any) -> dict[str, Any]:
    return {"index": index, "reason": "files_changed"}


def test_every_decision_is_carried(
    monkeypatch: pytest.MonkeyPatch, folders: ReviewFolders
) -> None:
    asked = _answer(monkeypatch, folders, "contest-files")
    assert not_carried(folders, b"[]", count=2, source_id="s") == {}
    assert (asked["action"], asked["previous_decisions"], asked["carry_source_id"]) == (
        "carry",
        b"[]",
        "s",
    )
    assert isinstance(asked["run_id"], uuid.UUID) and asked["inputs_dir"] == folders.inputs


def test_a_file_in_two_places_is_carried_for_each(
    monkeypatch: pytest.MonkeyPatch, folders: ReviewFolders
) -> None:
    _answer(monkeypatch, folders, "contest-copies-file")
    assert not_carried(folders, b"[]", count=1, source_id="s") == {}


def test_those_that_do_not_hold_are_named(
    monkeypatch: pytest.MonkeyPatch, folders: ReviewFolders
) -> None:
    _answer(monkeypatch, folders, "contest-group", notCarried=[_missed(1)])
    assert not_carried(folders, b"[]", count=2, source_id="s") == {1: "files_changed"}


@pytest.mark.parametrize(
    ("count", "changes"),
    [
        # One is neither carried nor named.
        (2, {}),
        (2, {"entries": [], "notCarried": [_missed(0)]}),
        (1, {"notCarried": [_missed(1)]}),
        (1, {"notCarried": [_missed(-1)]}),
        (1, {"notCarried": [_missed("0")]}),
        (1, {"notCarried": ["0"]}),
        (1, {"notCarried": None}),
        (1, {"entries": None}),
    ],
)
def test_an_answer_that_leaves_a_decision_open(
    monkeypatch: pytest.MonkeyPatch, folders: ReviewFolders, count: int, changes: dict[str, Any]
) -> None:
    _answer(monkeypatch, folders, "contest-group", **changes)
    with pytest.raises(BomLensContractError):
        not_carried(folders, b"[]", count=count, source_id="s")


def test_decisions_the_sbom_has_nothing_of(
    monkeypatch: pytest.MonkeyPatch, folders: ReviewFolders
) -> None:
    _answer(monkeypatch, folders, "matched-none")
    assert reviewed_sbom(folders, b"[]") is None


def test_a_step_that_failed_is_not_nothing_to_do(
    monkeypatch: pytest.MonkeyPatch, folders: ReviewFolders
) -> None:
    def run_review(*, work_dir: Path, **_: Any) -> Path:
        out = work_dir / "out"
        shutil.copytree(ANSWERS / "matched-none" / "apply", out)
        path = out / "bomlens-result.json"
        manifest = json.loads(path.read_text())
        [step] = [s for s in manifest["steps"] if s["id"] == "match-apply"]
        step.update(status="failed", reason="bad_input")
        path.write_text(json.dumps(manifest))
        return out

    monkeypatch.setattr(engine, "run_review", run_review)
    with pytest.raises(BomLensContractError):
        reviewed_sbom(folders, b"[]")


def test_the_run_is_not_a_scans_and_its_errors_are_the_adapters(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    run_id = uuid.uuid4()
    seen: dict[str, Any] = {}

    def run_match_review(policy: Any, backend: Any, **given: Any) -> Any:
        seen.update(given)
        return SimpleNamespace(output_dir=str(tmp_path / "out"))

    monkeypatch.setattr(engine, "build_policy", lambda **_: ("policy", "options"))
    monkeypatch.setattr(engine, "_recording_backend", lambda options: options)
    monkeypatch.setattr(engine, "run_match_review", run_match_review)
    given: dict[str, Any] = {
        "action": "apply",
        "run_id": run_id,
        "work_dir": tmp_path,
        "inputs_dir": tmp_path / "in",
        "decisions": b"[]",
    }
    assert engine.run_review(**given) == tmp_path / "out"
    assert (seen["scan_id"], seen["scan_dir"], seen["result_dir"], seen["decisions"]) == (
        run_id.hex,
        tmp_path,
        tmp_path / "in",
        b"[]",
    )

    def refused(*_: Any, **__: Any) -> Any:
        raise BomLensError("no")

    monkeypatch.setattr(engine, "run_match_review", refused)
    with pytest.raises(BomLensEngineError):
        engine.run_review(**given)


@pytest.mark.parametrize("error", [EngineWroteNoResult, BomLensError])
def test_what_the_review_printed_is_not_repeated(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    error: type[BomLensError],
) -> None:
    """The kept files hold file names, and so can the lines of an error about them."""

    def refused(*_: Any, **given: Any) -> Any:
        on_log = given.get("on_log")
        if on_log is not None:
            on_log("postprocess", "cannot read src/secret.c")
        raise error("stage 2 exited 1")

    monkeypatch.setattr(engine, "build_policy", lambda **_: ("policy", "options"))
    monkeypatch.setattr(engine, "_recording_backend", lambda options: options)
    monkeypatch.setattr(engine, "run_match_review", refused)
    with pytest.raises((engine.EngineWroteNoResult, BomLensEngineError)) as caught:
        engine.run_review(
            action="apply",
            run_id=uuid.uuid4(),
            work_dir=tmp_path,
            inputs_dir=tmp_path / "in",
            decisions=b"[]",
        )
    assert "stage 2 exited 1" in str(caught.value)
    printed = capsys.readouterr()
    assert "secret" not in str(caught.value) + printed.out + printed.err
