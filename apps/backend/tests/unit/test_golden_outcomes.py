# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Gate outcomes and the run summary of golden-nightly.

Each gate case is one of same, different, missing, degraded. The summary
reads the records against the committed baselines, so a case that never ran
cannot drop out of the count, and the verdict reads as clean only when every
expected case was the same. A separate job posts the summary on the PR; its
trust checks are wired in the workflow and asserted here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[4]
GOLDEN = REPO / "apps/backend/tests/e2e/golden"
WORKFLOW = REPO / ".github/workflows/golden-nightly.yml"

sys.path.insert(0, str(GOLDEN))
import golden_summary as gs  # noqa: E402
import run_golden as rg  # noqa: E402

RUN_ID = "4242"
SHA = "a" * 40


def _baseline(name: str = "python-pip") -> dict:
    data: dict = json.loads((rg.baseline_dir("bomlens") / f"{name}.json").read_text())
    return data


def _jobs() -> dict:
    jobs: dict = yaml.safe_load(WORKFLOW.read_text())["jobs"]
    return jobs


# ---------------------------------------------------------------------------
# classify
# ---------------------------------------------------------------------------


class TestClassify:
    def test_identical_is_same(self) -> None:
        want = _baseline()
        assert rg.classify(json.loads(json.dumps(want)), want) == {
            "outcome": "same", "detail": "", "drift": [],
        }

    def test_a_changed_field_is_different(self) -> None:
        want = _baseline()
        got = dict(want, vulnerabilities_count=want["vulnerabilities_count"] + 1)
        result = rg.classify(got, want)
        assert result["outcome"] == "different"
        assert result["drift"] == ["vulnerabilities_count"]

    def test_a_failed_scan_is_degraded_not_different(self) -> None:
        want = _baseline()
        got = dict(want, scan_status="failed", components={"count": 0, "purls": []})
        result = rg.classify(got, want)
        assert result["outcome"] == "degraded"
        assert result["detail"] == "scan failed"
        assert "components" in result["drift"]

    def test_a_degraded_step_is_degraded_even_when_equal_to_its_baseline(self) -> None:
        # A baseline recorded from a degraded run must not turn a broken
        # step into "same".
        want = dict(_baseline(), stage_outcomes={"scancode": "timeout"})
        result = rg.classify(json.loads(json.dumps(want)), want)
        assert result["outcome"] == "degraded"
        assert result["detail"] == "degraded steps: scancode=timeout"
        assert result["drift"] == []

    def test_errors_and_missing_cases(self) -> None:
        err = rg.harness_error(RuntimeError("trigger failed 500"))
        assert err["outcome"] == "degraded"
        assert err["detail"] == "RuntimeError: trigger failed 500"
        assert rg.missing("fixture missing")["outcome"] == "missing"

    def test_write_result_refuses_an_unknown_outcome(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="clean"):
            rg.write_result(tmp_path, "x", "source", {"outcome": "clean"})
        rg.write_result(None, "x", "source", {"outcome": "clean"})  # no folder: no-op
        rg.write_result(tmp_path, "x", "source", rg.missing("no baseline"))
        assert json.loads((tmp_path / "x.json").read_text()) == {
            "name": "x", "kind": "source", "outcome": "missing",
            "detail": "no baseline", "drift": [],
        }


# ---------------------------------------------------------------------------
# The image gate in run_golden
# ---------------------------------------------------------------------------


class TestImageGate:
    def _stub(self, monkeypatch: pytest.MonkeyPatch, captures: dict) -> list:
        monkeypatch.setattr(rg, "login", lambda api: "t")
        monkeypatch.setattr(rg, "_team", lambda api, token: "team")
        calls: list = []

        def scan_image(api, token, team, name, ref, *, shadow=True):  # type: ignore[no-untyped-def]
            calls.append((name, shadow))
            value = captures[name]
            if isinstance(value, Exception):
                raise value
            return value

        monkeypatch.setattr(rg, "scan_image", scan_image)
        return calls

    def test_each_image_gets_an_outcome(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        base, results = tmp_path / "base", tmp_path / "results"
        base.mkdir()
        same = dict(_baseline(), engine="bomlens")
        (base / "a.json").write_text(json.dumps(same))
        (base / "b.json").write_text(json.dumps(same))
        (base / "c.json").write_text(json.dumps(same))
        calls = self._stub(monkeypatch, {
            "a": same,
            "b": dict(same, licenses=[]),
            "c": RuntimeError("trigger failed 422"),
        })
        images = [{"name": n, "ref": "r"} for n in ("a", "b", "c", "d")]
        assert rg.image_gate_main("http://api", images, base, update=False,
                                  results=results) == 1
        # The gate capture carries the engine fields, not the shadow part.
        assert calls == [("a", False), ("b", False), ("c", False)]
        got = {p.stem: json.loads(p.read_text())["outcome"] for p in results.glob("*.json")}
        assert got == {"a": "same", "b": "different", "c": "degraded", "d": "missing"}
        assert json.loads((results / "a.json").read_text())["kind"] == "container"

    def test_update_writes_the_baselines(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        capture = dict(_baseline(), engine="bomlens")
        self._stub(monkeypatch, {"a": capture})
        base = tmp_path / "containers"
        assert rg.image_gate_main("http://api", [{"name": "a", "ref": "r"}], base,
                                  update=True, results=None) == 0
        assert json.loads((base / "a.json").read_text()) == capture

    def test_main_routes_images_to_the_gate_for_bomlens_only(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        seen: list = []

        def image_gate_main(api, images, base, *, update, results):  # type: ignore[no-untyped-def]
            seen.append(([i["name"] for i in images], base, update, results))
            return 0

        monkeypatch.setattr(rg, "image_gate_main", image_gate_main)
        argv = ["run_golden.py", "--api", "http://api", "--images", str(rg.IMAGE_LIST),
                "--names", "container-debian-slim", "--results-out", str(tmp_path)]
        monkeypatch.setattr(sys, "argv", argv)
        monkeypatch.setenv("GOLDEN_ENGINE", "inprocess")
        with pytest.raises(SystemExit) as exc:
            rg.main()
        assert exc.value.code == 2
        monkeypatch.setenv("GOLDEN_ENGINE", "bomlens")
        assert rg.main() == 0
        assert seen == [(["container-debian-slim"], rg.container_baseline_dir("bomlens"),
                         False, tmp_path)]

    def test_container_baselines_stay_out_of_the_source_globs(self) -> None:
        folder = rg.container_baseline_dir("bomlens")
        assert folder.parent == rg.baseline_dir("bomlens")
        sources = {p.stem for p in rg.baseline_dir("bomlens").glob("*.json")}
        assert not sources & {i["name"] for i in rg.load_images()}


# ---------------------------------------------------------------------------
# golden_summary
# ---------------------------------------------------------------------------


def _write(folder: Path, name: str, result: dict, kind: str = "source") -> None:
    rg.write_result(folder, name, kind, result)


class TestSummary:
    EXPECTED = {"node": "source", "go": "source", "container-x": "container",
                "rust": "source"}

    def test_every_outcome_is_counted_and_absent_cases_are_missing(
        self, tmp_path: Path
    ) -> None:
        _write(tmp_path, "node", {"outcome": "same", "detail": "", "drift": []})
        _write(tmp_path, "go", {"outcome": "different", "detail": "", "drift": ["licenses"]})
        _write(tmp_path, "container-x", rg.harness_error(RuntimeError("boom")), "container")
        rows = gs.summarise(self.EXPECTED, gs.read_results(tmp_path))
        assert gs.counts(rows) == {"same": 1, "different": 1, "missing": 1, "degraded": 1}
        rust = next(r for r in rows if r["name"] == "rust")
        assert rust["outcome"] == "missing"

    def test_no_records_at_all_is_all_missing_never_clean(self, tmp_path: Path) -> None:
        rows = gs.summarise(self.EXPECTED, gs.read_results(tmp_path / "none"))
        assert gs.counts(rows)["missing"] == 4
        text = gs.verdict(rows)
        assert text.startswith("Not a clean comparison")
        assert "matched" not in text

    def test_only_all_same_reads_clean(self, tmp_path: Path) -> None:
        for name in self.EXPECTED:
            _write(tmp_path, name, {"outcome": "same", "detail": "", "drift": []})
        rows = gs.summarise(self.EXPECTED, gs.read_results(tmp_path))
        assert gs.verdict(rows) == "All 4 expected cases ran and matched their baselines."
        assert gs.verdict([]).startswith("Nothing was compared")

    def test_unknown_and_unexpected_records_are_degraded(self, tmp_path: Path) -> None:
        (tmp_path / "node.json").write_text('{"outcome": "clean"}')
        (tmp_path / "go.json").write_text("not json")
        _write(tmp_path, "stray", {"outcome": "same", "detail": "", "drift": []})
        rows = {r["name"]: r for r in gs.summarise(self.EXPECTED, gs.read_results(tmp_path))}
        assert rows["node"]["outcome"] == "degraded"
        assert rows["go"]["outcome"] == "degraded"
        assert rows["stray"]["outcome"] == "degraded"

    def test_expected_cases_come_from_the_baselines(self) -> None:
        bomlens = gs.expected_cases("bomlens")
        inprocess = gs.expected_cases("inprocess")
        images = {i["name"] for i in rg.load_images()}
        assert {n for n, k in bomlens.items() if k == "container"} == images
        assert set(inprocess) == {p.stem for p in rg.baseline_dir("inprocess").glob("*.json")}
        assert not set(inprocess) & images

    def test_main_writes_both_files_and_fails_unless_clean(self, tmp_path: Path) -> None:
        results = tmp_path / "r"
        for name in gs.expected_cases("inprocess"):
            _write(results, name, {"outcome": "same", "detail": "", "drift": []})
        md, js = tmp_path / "s.md", tmp_path / "s.json"
        argv = ["--results", str(results), "--engine", "inprocess", "--run-id", RUN_ID,
                "--head-sha", SHA, "--out-md", str(md), "--out-json", str(js)]
        assert gs.main(argv) == 0
        meta = json.loads(js.read_text())
        assert (meta["run_id"], meta["head_sha"], meta["clean"]) == (RUN_ID, SHA, True)
        assert "matched their baselines" in md.read_text()
        name = next(iter(gs.expected_cases("inprocess")))
        (results / f"{name}.json").unlink()
        assert gs.main(argv) == 1
        assert json.loads(js.read_text())["counts"]["missing"] == 1
        assert "matched" not in md.read_text().split("\n")[4]

    @pytest.mark.parametrize("flag,value", [("--run-id", "12a"), ("--head-sha", "abc")])
    def test_main_refuses_malformed_run_identity(
        self, tmp_path: Path, flag: str, value: str
    ) -> None:
        argv = {"--results": str(tmp_path), "--engine": "bomlens", "--run-id": RUN_ID,
                "--head-sha": SHA, "--out-md": str(tmp_path / "m"),
                "--out-json": str(tmp_path / "j")}
        argv[flag] = value
        with pytest.raises(SystemExit):
            gs.main([x for kv in argv.items() for x in kv])

    def test_table_cells_cannot_break_the_table(self) -> None:
        assert gs._cell("a|b\n`c`") == "a\\|b 'c'"
        # No HTML, no mention of a user or team from a record's text.
        assert gs._cell("<img src=x> @org/team") == "&lt;img src=x&gt; &#64;org/team"

    def test_an_unexpected_record_cannot_inject_rows(self, tmp_path: Path) -> None:
        _write(tmp_path, "stray", {"outcome": "same", "detail": "", "drift": []},
               kind="x |\n| forged | row")
        rows = gs.summarise({}, gs.read_results(tmp_path))
        table = gs.markdown(rows, "bomlens", RUN_ID, SHA)
        assert "\n| forged" not in table


# ---------------------------------------------------------------------------
# Workflow wiring of the summary and the comment
# ---------------------------------------------------------------------------


class TestWorkflow:
    def test_every_gate_step_writes_outcomes_that_reach_the_summary(self) -> None:
        jobs = _jobs()
        gate = next(s for s in jobs["golden"]["steps"]
                    if s.get("name", "").startswith("Golden drift gate"))
        assert gate["env"]["GOLDEN_RESULTS_DIR"] == "${{ github.workspace }}/golden-results"
        for job in ("golden", "golden-containers"):
            upload = next(s for s in jobs[job]["steps"] if s.get("name") == "Upload gate outcomes")
            assert upload["if"].startswith("always()"), job
            assert upload["with"]["name"].startswith("golden-results-"), job
        summary = jobs["golden-summary"]
        assert summary["needs"] == ["golden", "golden-containers"]
        assert summary["if"].startswith("${{ always()")
        assert summary["permissions"] == {"contents": "read"}
        download = next(s for s in summary["steps"] if "download-artifact" in s.get("uses", ""))
        assert download["with"]["pattern"] == "golden-results-*"
        build = next(s for s in summary["steps"] if s.get("name") == "Build the outcome table")
        assert "golden_summary.py" in build["run"]
        # The script's exit status reaches the step after the summary is written.
        assert build["run"].rstrip().endswith('exit "$status"')

    def test_only_the_comment_job_can_write_and_it_runs_nothing_from_the_branch(self) -> None:
        workflow = yaml.safe_load(WORKFLOW.read_text())
        assert workflow["permissions"] == {"contents": "read", "packages": "read"}
        writers = {
            name for name, job in workflow["jobs"].items()
            if any(v == "write" for v in (job.get("permissions") or {}).values())
        }
        assert writers == {"golden-pr-comment", "nightly-alert"}
        job = workflow["jobs"]["golden-pr-comment"]
        assert job["permissions"] == {"pull-requests": "write"}
        # The artifact is read by the id golden-summary's upload returned.
        download = next(s for s in job["steps"] if "download-artifact" in s.get("uses", ""))
        assert download["with"]["artifact-ids"] == (
            "${{ needs.golden-summary.outputs.artifact_id }}"
        )
        assert "name" not in download["with"]
        summary = workflow["jobs"]["golden-summary"]
        assert summary["outputs"]["artifact_id"] == "${{ steps.upload.outputs.artifact-id }}"
        for name in ("golden", "golden-containers"):
            checkout = next(s for s in workflow["jobs"][name]["steps"]
                            if s.get("uses", "").startswith("actions/checkout"))
            assert checkout["with"]["persist-credentials"] is False, name
        assert job["needs"] == "golden-summary"
        assert "github.event_name == 'workflow_dispatch'" in job["if"]
        uses = [s.get("uses", "") for s in job["steps"]]
        assert not any(u.startswith(("actions/checkout", "./")) for u in uses), uses
        assert not any("setup-python" in u for u in uses)
        run = next(s["run"] for s in job["steps"] if "run" in s)
        assert "python" not in run and "docker" not in run

    def test_the_comment_checks_run_identity_and_the_pr_head(self) -> None:
        job = _jobs()["golden-pr-comment"]
        step = next(s for s in job["steps"] if "run" in s)
        env, run = step["env"], step["run"]
        assert env["RUN_ID"] == "${{ github.run_id }}"
        assert env["HEAD_SHA"] == "${{ github.sha }}"
        assert env["BRANCH"] == "${{ github.ref_name }}"
        # Context values reach the script through env only.
        assert "${{" not in run
        assert 'if [ "$art_run" != "$RUN_ID" ] || [ "$art_sha" != "$HEAD_SHA" ]; then' in run
        assert 'if [ "$pr_sha" != "$HEAD_SHA" ]; then' in run
        # One comment, edited in place, and never by an older run.
        assert "-X PATCH" in run and "<!-- golden-nightly-summary -->" in run
        assert '[ "$posted_run" -gt "$RUN_ID" ]' in run
        assert "-F body=@" in run
        assert job["concurrency"]["cancel-in-progress"] is False
