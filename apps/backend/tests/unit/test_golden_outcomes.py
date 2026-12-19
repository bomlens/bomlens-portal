# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Gate outcomes and the run summary of golden-nightly.

Each gate case is one of same, different, missing, degraded. The summary
reads the records against the fixture folders and images, so a case that
never ran cannot drop out of the count, and the verdict reads as clean only
when every gate job succeeded and every expected case was the same. The PR
comment is built and posted by golden-comment.yml from the default branch;
its renderer and trust checks are asserted here.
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
import golden_comment as gc  # noqa: E402
import golden_summary as gs  # noqa: E402
import run_golden as rg  # noqa: E402

COMMENT_WORKFLOW = REPO / ".github/workflows/golden-comment.yml"
NEEDS_OK = json.dumps({"golden": {"result": "success"}, "golden-containers": {"result": "skipped"}})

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

    @pytest.mark.parametrize("bad", [
        RuntimeError("trigger failed 422"),
        {"scan_status": "failed"},
        {"stage_outcomes": {"vulnerability_scan": "unavailable"}},
    ])
    def test_an_update_with_a_failed_case_writes_nothing_and_fails(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad: object
    ) -> None:
        good = dict(_baseline(), engine="bomlens")
        capture = bad if isinstance(bad, Exception) else dict(good, **bad)
        self._stub(monkeypatch, {"a": good, "b": capture})
        base = tmp_path / "containers"
        images = [{"name": n, "ref": "r"} for n in ("a", "b")]
        assert rg.image_gate_main("http://api", images, base, update=True, results=None) == 1
        assert not base.exists()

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

    def test_expected_cases_are_the_fixtures_and_images_not_the_baselines(self) -> None:
        bomlens = gs.expected_cases("bomlens")
        inprocess = gs.expected_cases("inprocess")
        images = {i["name"] for i in rg.load_images()}
        fixtures = {p.name for p in (GOLDEN / "fixtures").iterdir() if p.is_dir()}
        assert {n for n, k in bomlens.items() if k == "container"} == images
        assert set(inprocess) == fixtures
        assert set(bomlens) == fixtures | images
        # Every expected case has its baseline today.
        assert gs.missing_baselines("bomlens", bomlens) == set()
        assert gs.missing_baselines("inprocess", inprocess) == set()

    def test_a_fixture_without_a_baseline_is_missing_whatever_its_record(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path / "golden"
        for name in ("node", "go"):
            (root / "fixtures" / name).mkdir(parents=True)
        (root / "baselines").mkdir()
        (root / "baselines" / "node.json").write_text("{}")
        (root / "fixtures" / "README.md").write_text("x")
        (root / "fixtures" / "linked").symlink_to(root / "fixtures" / "node")
        expected = gs.expected_cases("inprocess", root)
        assert expected == {"node": "source", "go": "source"}
        results = tmp_path / "r"
        for name in expected:
            _write(results, name, {"outcome": "same", "detail": "", "drift": []})
        rows, problems = gs.build(results, "inprocess", root,
                                  [{"name": "golden", "conclusion": "success"}])
        go = next(r for r in rows if r["name"] == "go")
        assert (go["outcome"], go["detail"]) == ("missing", "no baseline committed for this engine")
        assert not gs.is_clean(rows, problems)

    @pytest.mark.parametrize("raw", [
        {"outcome": "same", "detail": "", "drift": ["licenses"]},
        {"outcome": "same", "detail": "fine"},
        {"outcome": "different", "drift": ["<b>"]},
        {"outcome": "different", "drift": "licenses"},
        {"outcome": "different", "detail": "x" * 5000},
        {"outcome": "same", "kind": "image"},
        ["same"],
    ])
    def test_a_record_outside_the_schema_is_degraded(self, raw: object) -> None:
        record = gs.validate_record(raw)
        assert record["outcome"] == "degraded"
        assert record["detail"].startswith("invalid record")

    def test_a_failed_gate_job_is_never_clean(self, tmp_path: Path) -> None:
        for name in self.EXPECTED:
            _write(tmp_path, name, {"outcome": "same", "detail": "", "drift": []})
        rows = gs.summarise(self.EXPECTED, gs.read_results(tmp_path))
        ok = [{"name": "golden (node)", "conclusion": "success"},
              {"name": "golden (containers)", "conclusion": "success"},
              {"name": "golden-summary", "conclusion": "failure"}]
        assert gs.job_problems(ok, "bomlens") == []
        assert gs.is_clean(rows, [])
        for jobs, engine, problem in (
            ([dict(ok[0], conclusion="failure"), ok[1]], "bomlens", "golden (node): failure"),
            ([ok[0], dict(ok[1], conclusion="cancelled")], "bomlens",
             "golden (containers): cancelled"),
            ([ok[0]], "bomlens", "golden (containers): did not run"),
            ([ok[0]], "inprocess", None),
            ([], "inprocess", "no golden scan job ran"),
            (gs.jobs_from_needs({"golden": {"result": "failure"},
                                 "golden-containers": {"result": "success"}}),
             "bomlens", "golden: failure"),
        ):
            problems = gs.job_problems(jobs, engine)
            assert problems == ([problem] if problem else []), (jobs, engine)
            if problem:
                assert not gs.is_clean(rows, problems)
                assert gs.verdict(rows, problems).startswith("Not a clean comparison")

    def test_main_writes_both_files_and_fails_unless_clean(self, tmp_path: Path) -> None:
        results = tmp_path / "r"
        for name in gs.expected_cases("inprocess"):
            _write(results, name, {"outcome": "same", "detail": "", "drift": []})
        md, js = tmp_path / "s.md", tmp_path / "s.json"
        argv = ["--results", str(results), "--engine", "inprocess", "--run-id", RUN_ID,
                "--head-sha", SHA, "--needs-json", NEEDS_OK,
                "--out-md", str(md), "--out-json", str(js)]
        assert gs.main(argv) == 0
        meta = json.loads(js.read_text())
        assert (meta["run_id"], meta["head_sha"], meta["clean"]) == (RUN_ID, SHA, True)
        assert "matched their baselines" in md.read_text()
        name = next(iter(gs.expected_cases("inprocess")))
        (results / f"{name}.json").unlink()
        assert gs.main(argv) == 1
        assert json.loads(js.read_text())["counts"]["missing"] == 1
        assert "matched" not in md.read_text().split("\n")[4]
        _write(results, name, {"outcome": "same", "detail": "", "drift": []})
        failed = json.dumps({"golden": {"result": "failure"}})
        assert gs.main([*argv[:9], failed, *argv[10:]]) == 1
        assert json.loads(js.read_text())["jobs"] == ["golden: failure"]

    @pytest.mark.parametrize("flag,value", [("--run-id", "12a"), ("--head-sha", "abc")])
    def test_main_refuses_malformed_run_identity(
        self, tmp_path: Path, flag: str, value: str
    ) -> None:
        argv = {"--results": str(tmp_path), "--engine": "bomlens", "--run-id": RUN_ID,
                "--head-sha": SHA, "--needs-json": NEEDS_OK, "--out-md": str(tmp_path / "m"),
                "--out-json": str(tmp_path / "j")}
        argv[flag] = value
        with pytest.raises(SystemExit):
            gs.main([x for kv in argv.items() for x in kv])

    def test_table_cells_cannot_break_the_table(self) -> None:
        assert gs._cell("a|b\n`c`") == "a\\|b 'c'"
        # No HTML, no mention of a user or team from a record's text.
        assert gs._cell("<img src=x> @org/team") == "&lt;img src=x&gt; &#64;org/team"
        # No link, image, emphasis or autolink either.
        cell = gs._cell("![x](https://evil.example) **bold** _i_ www.evil.example")
        for raw in ("](", "**", "https:", "www.", " _i_ "):
            assert raw not in cell, raw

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

    def test_the_scan_workflow_writes_nothing_but_the_alert(self) -> None:
        workflow = yaml.safe_load(WORKFLOW.read_text())
        assert workflow["permissions"] == {"contents": "read", "packages": "read"}
        writers = {
            name for name, job in workflow["jobs"].items()
            if any(v == "write" for v in (job.get("permissions") or {}).values())
        }
        assert writers == {"nightly-alert"}
        for name in ("golden", "golden-containers"):
            checkout = next(s for s in workflow["jobs"][name]["steps"]
                            if s.get("uses", "").startswith("actions/checkout"))
            assert checkout["with"]["persist-credentials"] is False, name
            steps = [s.get("name") for s in workflow["jobs"][name]["steps"]]
            # The records leave the job after the database check, whose
            # failure fails the job.
            assert steps.index("Trivy database the scans read") < steps.index(
                "Upload gate outcomes"), name
        summary = workflow["jobs"]["golden-summary"]
        build = next(s for s in summary["steps"] if s.get("name") == "Build the outcome table")
        assert build["env"]["NEEDS"] == "${{ toJSON(needs) }}"
        assert '--needs-json "$NEEDS"' in build["run"]
        assert build["run"].lstrip().startswith("set +e")

    def test_the_run_name_carries_mode_and_engine(self) -> None:
        name = yaml.safe_load(WORKFLOW.read_text())["run-name"]
        assert "golden-nightly {0} engine={1}" in name
        for title in ("golden-nightly gate engine=inprocess", "golden-nightly gate engine=bomlens"):
            assert title in name and gc.parse_title(title) == ("gate", title.rsplit("=", 1)[1])
        for mode in ("shadow", "refresh", "update"):
            assert f"'{mode}'" in name
        assert gc.parse_title("golden-nightly gate engine=bomlens\n| x") is None


def _comment_job() -> dict:
    job: dict = yaml.safe_load(COMMENT_WORKFLOW.read_text())["jobs"]["comment"]
    return job


class TestCommentWorkflow:
    def test_it_runs_from_the_default_branch_on_a_finished_dispatched_run(self) -> None:
        workflow = yaml.safe_load(COMMENT_WORKFLOW.read_text())
        triggers = workflow.get("on", workflow.get(True))
        assert triggers == {"workflow_run": {"workflows": ["golden-nightly"],
                                             "types": ["completed"]}}
        assert workflow["permissions"] == {}
        job = _comment_job()
        for fragment in (
            "github.event.workflow_run.event == 'workflow_dispatch'",
            "github.event.workflow_run.path == '.github/workflows/golden-nightly.yml'",
            "github.event.workflow_run.head_repository.full_name == github.repository",
            "github.event.workflow_run.head_branch == 'engine/bomlens-next'",
        ):
            assert fragment in job["if"]
        assert job["permissions"] == {"actions": "read", "contents": "read",
                                      "pull-requests": "write"}
        assert job["concurrency"]["cancel-in-progress"] is False

    def test_it_runs_only_default_branch_code_and_reads_the_branch_as_data(self) -> None:
        steps = _comment_job()["steps"]
        checkouts = [s for s in steps if s.get("uses", "").startswith("actions/checkout")]
        # One checkout, of the default branch: code, expected cases, baselines
        # and the ownership check all come from it.
        (trusted,) = checkouts
        assert "ref" not in trusted["with"] and trusted["with"]["path"] == "trusted"
        assert trusted["with"]["persist-credentials"] is False
        assert trusted["with"]["sparse-checkout"].split() == [
            "apps/backend/tests/e2e/golden", "scripts/bomlens"]
        runs = "\n".join(s.get("run", "") for s in steps)
        assert "python3 trusted/apps/backend/tests/e2e/golden/golden_comment.py" in runs
        assert "--root trusted/apps/backend/tests/e2e/golden" in runs
        assert ('--repo trusted --branch "$BRANCH" --live-tip "$LIVE_TIP" '
                '--history "$HISTORY"') in runs
        assert '--golden "$GOLDEN"' in runs
        assert "${{" not in runs
        download = next(s for s in steps if "download-artifact" in s.get("uses", ""))
        assert download["with"]["run-id"] == "${{ github.event.workflow_run.id }}"
        assert download["with"]["pattern"] == "golden-results-*"

    def test_it_posts_only_on_the_current_pr_head_and_never_over_a_newer_run(self) -> None:
        run = next(s["run"] for s in _comment_job()["steps"]
                   if s.get("name") == "Post or update the PR comment")
        assert 'if [ "$pr_sha" != "$HEAD_SHA" ]; then' in run
        assert '[ "$posted_run" -gt "$RUN_ID" ]' in run
        assert '[ "$posted_attempt" -gt "$ATTEMPT" ]' in run
        assert "-X PATCH" in run and "-F body=@" in run
        build = next(s["run"] for s in _comment_job()["steps"]
                     if s.get("name") == "Build the comment")
        assert "3) echo \"post=false\"" in build

    def test_it_gives_the_ownership_check_the_live_tip_and_its_parents_place(self) -> None:
        steps = _comment_job()["steps"]
        names = [s.get("name") for s in steps]
        assert names.index("The scanned commit") < names.index("Build the comment")
        source = steps[names.index("The scanned commit")]["run"]
        assert 'ls-remote origin "refs/heads/$BRANCH"' in source
        assert 'if [ "$tip" = "$HEAD_SHA" ] && git -C trusted fetch -q --depth=2' in source
        assert "compare/$parent...$(git -C trusted rev-parse HEAD)" in source
        assert '$2 == r {print $1}' in source
        assert 'diff --quiet "$parent" HEAD -- apps/backend/tests/e2e/golden' in source


class TestComment:
    URL = "https://github.com/o/r/actions/runs/4242"

    def _args(self, tmp_path: Path, **over: object) -> dict:
        args: dict = {"title": "golden-nightly gate engine=inprocess", "root": GOLDEN,
                      "results": tmp_path, "run_id": RUN_ID, "attempt": "2",
                      "head_sha": SHA, "run_url": self.URL,
                      "jobs": [{"name": "golden (node)", "conclusion": "success"}]}
        args.update(over)
        return args

    def test_the_header_says_it_is_a_branch_run_and_not_a_gate(self, tmp_path: Path) -> None:
        body = gc.comment(**self._args(tmp_path))
        assert body is not None
        assert body.splitlines()[2] == gc.HEADER
        assert "not a merge gate" in gc.HEADER and "`engine/bomlens-next`" in gc.HEADER

    def test_a_clean_run_and_its_identity_line(self, tmp_path: Path) -> None:
        for name in gs.expected_cases("inprocess"):
            _write(tmp_path, name, {"outcome": "same", "detail": "", "drift": []})
        body = gc.comment(**self._args(tmp_path))
        assert body is not None
        lines = body.splitlines()
        assert lines[0] == gc.MARKER
        assert lines[1] == f"<!-- run_id={RUN_ID} attempt=2 head={SHA} -->"
        assert "matched their baselines" in body and body.rstrip().endswith(f"({self.URL})")

    def test_forged_records_cannot_make_a_failed_run_clean_or_inject(self, tmp_path: Path) -> None:
        for name in gs.expected_cases("inprocess"):
            _write(tmp_path, name, {"outcome": "same", "detail": "", "drift": []})
        (tmp_path / "stray.json").write_text(json.dumps(
            {"outcome": "same", "kind": "source", "detail": "<!-- run_id=9999999999 -->"}))
        jobs = [{"name": "golden (node)", "conclusion": "failure"}]
        body = gc.comment(**self._args(tmp_path, jobs=jobs))
        assert body is not None
        assert "matched" not in body and "golden (node)&#58; failure" in body
        assert body.count("<!--") == 2

    @pytest.mark.parametrize("title", [
        "golden-nightly update engine=bomlens", "golden-nightly shadow engine=bomlens",
        "golden-nightly refresh engine=inprocess", "something else",
    ])
    def test_only_a_gate_run_gets_a_comment(self, tmp_path: Path, title: str) -> None:
        assert gc.comment(**self._args(tmp_path, title=title)) is None

    @pytest.mark.parametrize("over", [
        {"run_id": "12a"}, {"attempt": "x"}, {"head_sha": "abc"},
        {"run_url": "https://evil.example/actions/runs/1"},
    ])
    def test_malformed_run_identity_is_refused(self, tmp_path: Path, over: dict) -> None:
        with pytest.raises(ValueError):
            gc.comment(**self._args(tmp_path, **over))

    def test_jobs_come_from_every_api_page(self) -> None:
        pages = [{"jobs": [{"name": "golden (node)", "conclusion": "success"}]},
                 {"jobs": [{"name": "golden (go)", "conclusion": None}, {"id": 1}]}]
        assert gc.jobs_from_api(pages) == [
            {"name": "golden (node)", "conclusion": "success"},
            {"name": "golden (go)", "conclusion": None},
        ]

    def test_dry_run_prints_and_writes_nothing(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        jobs = tmp_path / "jobs.json"
        jobs.write_text(json.dumps([{"jobs": [{"name": "golden", "conclusion": "success"}]}]))
        argv = ["--title", "golden-nightly gate engine=inprocess", "--root", str(GOLDEN),
                "--results", str(tmp_path / "none"), "--jobs-json", str(jobs),
                "--run-id", RUN_ID, "--attempt", "1", "--head-sha", SHA,
                "--run-url", self.URL, "--dry-run", "--no-source-check"]
        assert gc.main(argv) == 0
        assert capsys.readouterr().out.startswith(gc.MARKER)
        assert gc.main([*argv[:1], "golden-nightly update engine=bomlens", *argv[2:]]) == 3


TIP = "c" * 40
SOURCE_OK = ["--history", "ahead", "--golden", "same"]


class TestSource:
    """Only the engine-bump branch's current, bot-made tip gets a comment."""

    def _ok(self, **over: object) -> list[str]:
        args: dict = {
            "branch": "engine/bomlens-next",
            "head_sha": TIP,
            "live_tip": TIP,
            "history": "ahead",
            "golden": "same",
            "owner": [],
        }
        args.update(over)
        problems: list[str] = gc.source_problems(**args)
        return problems

    def test_the_bump_tip_passes(self) -> None:
        assert self._ok() == [] and self._ok(history="identical") == []

    @pytest.mark.parametrize(
        "branch", ["main", "engine/golden-compare-hardening", "engine/bomlens-next-x", ""]
    )
    def test_any_other_branch_is_refused(self, branch: str) -> None:
        assert self._ok(branch=branch) == [f"{branch!r} is not engine/bomlens-next"]

    def test_a_moved_or_missing_tip_is_refused(self) -> None:
        assert "not the scanned commit" in self._ok(live_tip="d" * 40)[0]
        assert "nothing" in self._ok(live_tip="")[0]

    @pytest.mark.parametrize("history", ["behind", "diverged", ""])
    def test_a_parent_off_default_history_is_refused(self, history: str) -> None:
        assert "default-branch history" in self._ok(history=history)[0]

    @pytest.mark.parametrize("golden", ["differs", ""])
    def test_baselines_other_than_the_default_branchs_are_refused(self, golden: str) -> None:
        assert "baselines are not the default branch's" in self._ok(golden=golden)[0]

    def test_ownership_problems_refuse(self) -> None:
        assert self._ok(owner=["x was written by someone"]) == ["x was written by someone"]

    def _repo(self, tmp_path: Path, body: str) -> Path:
        check = tmp_path / "scripts" / "bomlens" / "check-bump.py"
        check.parent.mkdir(parents=True)
        check.write_text(body)
        return tmp_path

    def test_the_default_branchs_check_runs_in_its_checkout(self, tmp_path: Path) -> None:
        repo = self._repo(
            tmp_path,
            "import os\n"
            "def check_owner(tip):\n"
            f"    ok = os.getcwd() == os.path.realpath({str(tmp_path)!r}) and tip == {TIP!r}\n"
            "    return [] if ok else ['wrong']\n",
        )
        here = Path.cwd()
        assert gc.owner_problems(repo, TIP) == []
        assert Path.cwd() == here
        assert gc.owner_problems(repo, "e" * 40) == ["wrong"]

    @pytest.mark.parametrize(
        "body",
        [
            "def check_owner(tip):\n    raise RuntimeError('git failed')\n",
            "def check_owner(tip):\n    return None\n",
            "def check_owner(tip):\n    return [1]\n",
            "raise SystemExit(0)\n",
            "x = 1\n",
        ],
    )
    def test_a_failing_check_refuses(self, tmp_path: Path, body: str) -> None:
        problems = gc.owner_problems(self._repo(tmp_path, body), TIP)
        assert problems and problems != []

    def test_no_check_on_the_default_branch_refuses(self, tmp_path: Path) -> None:
        assert gc.owner_problems(tmp_path, TIP) == [
            "the default branch has no scripts/bomlens/check-bump.py"
        ]

    def _argv(self, tmp_path: Path, *extra: str) -> list[str]:
        jobs = tmp_path / "jobs.json"
        jobs.write_text("[]")
        return [
            "--title",
            "golden-nightly gate engine=inprocess",
            "--root",
            str(GOLDEN),
            "--results",
            str(tmp_path / "none"),
            "--jobs-json",
            str(jobs),
            "--run-id",
            RUN_ID,
            "--attempt",
            "1",
            "--head-sha",
            TIP,
            "--run-url",
            TestComment.URL,
            "--out",
            str(tmp_path / "out.md"),
            *extra,
        ]

    def test_main_posts_nothing_for_a_refused_source(self, tmp_path: Path) -> None:
        repo = self._repo(tmp_path, "def check_owner(tip):\n    return ['a person']\n")
        for extra in (
            ["--branch", "main", "--live-tip", TIP, *SOURCE_OK],
            ["--branch", "engine/bomlens-next", "--live-tip", TIP, *SOURCE_OK],
            ["--branch", "engine/bomlens-next", "--live-tip", "", *SOURCE_OK],
            ["--branch", "engine/bomlens-next", "--live-tip", TIP, "--history", "ahead"],
        ):
            assert gc.main(self._argv(tmp_path, "--repo", str(repo), *extra)) == 3
            assert not (tmp_path / "out.md").exists()

    def test_main_posts_for_the_bump_tip(self, tmp_path: Path) -> None:
        repo = self._repo(tmp_path, "def check_owner(tip):\n    return []\n")
        argv = self._argv(
            tmp_path,
            "--repo",
            str(repo),
            "--branch",
            "engine/bomlens-next",
            "--live-tip",
            TIP,
            *SOURCE_OK,
        )
        assert gc.main(argv) == 0
        assert (tmp_path / "out.md").read_text().startswith(gc.MARKER)

    def test_the_source_check_is_skipped_only_in_a_dry_run(self, tmp_path: Path) -> None:
        with pytest.raises(SystemExit):
            gc.main(self._argv(tmp_path, "--no-source-check"))
        with pytest.raises(SystemExit):
            gc.main(self._argv(tmp_path))
