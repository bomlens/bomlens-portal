"""The SARIF upload step of the CI templates, against a scripted server.

What reaches the real API is covered by
``tests/integration/test_sarif_upload_templates.py``; here the server answers
what a test tells it to, so retries and refusals can be exercised.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from tests._sarif_templates import (
    BEGIN,
    CI_SYSTEMS,
    END,
    SHELLS,
    UPLOAD_STEP_NAMES,
    ci_environment,
    jenkins_upload_block,
    read_template,
    repo_root,
    step_environment,
    stub_tools,
    upload_script,
    upload_step,
)

API_KEY = "tos_abc_ordinary-key"
BASELINE_KEY = "tos_def_baseline-key"


class Server:
    def __init__(self) -> None:
        self.answers: list[tuple[int, dict[str, str], str]] = []
        self.requests: list[tuple[str, dict[str, str], bytes]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.requests.append((self.path, dict(self.headers), body))
                status, headers, answer = (
                    outer.answers.pop(0) if outer.answers else (202, {}, '{"run_id":"r"}')
                )
                self.send_response(status)
                for name, value in {"Content-Length": str(len(answer.encode())), **headers}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(answer.encode())

            def log_message(self, *args: Any) -> None:
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}/"


@pytest.fixture
def server() -> Iterator[Server]:
    instance = Server()
    thread = threading.Thread(target=instance.http.serve_forever, daemon=True)
    thread.start()
    yield instance
    instance.http.shutdown()


def run_step(
    ci: str,
    tmp_path: Path,
    server: Server | None,
    *,
    pull_request: bool = False,
    files: tuple[str, ...] = ("sast.sarif",),
    shell: list[str] | None = None,
    **overrides: str,
) -> tuple[subprocess.CompletedProcess[str], str]:
    work = tmp_path / "work"
    results = work / "trustedoss-sarif"
    results.mkdir(parents=True, exist_ok=True)
    for name in files:
        (results / name).write_text("{}", encoding="utf-8")
    tools, argv_log = stub_tools(tmp_path)
    values = {
        **ci_environment(ci, pull_request=pull_request),
        "TRUSTEDOSS_API_URL": server.url if server else "",
        "TRUSTEDOSS_PROJECT_ID": "p1",
        "TRUSTEDOSS_API_KEY": API_KEY,
        "TRUSTEDOSS_BASELINE_API_KEY": "" if pull_request else BASELINE_KEY,
        **overrides,
    }
    done = subprocess.run(
        [*(shell or SHELLS[ci]), upload_script(ci)],
        cwd=work,
        env=step_environment(tools, **values),
        capture_output=True,
        text=True,
        timeout=60,
    )
    return done, argv_log.read_text() if argv_log.exists() else ""


def test_every_template_carries_the_same_upload_block() -> None:
    canonical = read_template("sarif-upload.sh")
    for ci in CI_SYSTEMS:
        script = upload_script(ci)
        block = script[script.index(BEGIN) + len(BEGIN) : script.index(END)]
        assert block == canonical, f"{ci} differs from templates/sarif-upload.sh"


@pytest.mark.parametrize("name", ["Upload SARIF to BomLens Portal", "Upload SARIF to TRUSCA"])
def test_the_upload_step_is_found_under_its_current_and_old_name(name: str) -> None:
    steps: list[dict[str, Any]] = [{"name": "Checkout"}, {"name": name, "run": "true"}]
    assert upload_step(steps)["name"] == name


def test_no_other_step_is_taken_for_the_upload() -> None:
    with pytest.raises(StopIteration):
        upload_step([{"name": "Upload SARIF to GitHub"}, {"name": "Upload SARIF"}])


def test_the_jenkins_string_has_no_unescaped_backslash() -> None:
    """A single backslash in a Groovy `'''` string is eaten before the shell."""
    assert "\\" not in jenkins_upload_block().replace("\\\\", "")


@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_keys_are_not_in_the_arguments_or_the_log(ci: str, tmp_path: Path, server: Server) -> None:
    done, argv = run_step(ci, tmp_path, server)

    assert done.returncode == 0, done.stderr
    assert server.requests[0][1]["Authorization"] == f"Bearer {BASELINE_KEY}"
    assert "check_type=sast" in argv, "the curl shim did not see the call"
    for secret in (API_KEY, BASELINE_KEY):
        assert secret not in argv
        assert secret not in done.stdout + done.stderr


@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_a_pull_request_never_uses_the_baseline_key(
    ci: str, tmp_path: Path, server: Server
) -> None:
    """Even when the CI hands the pull request the baseline key."""
    done, _ = run_step(
        ci,
        tmp_path,
        server,
        pull_request=True,
        TRUSTEDOSS_BASELINE_JOB="true",
        TRUSTEDOSS_BASELINE_API_KEY=BASELINE_KEY,
    )

    assert done.returncode == 0, done.stderr
    assert server.requests[0][1]["Authorization"] == f"Bearer {API_KEY}"
    assert b"pull_request" in server.requests[0][2]


def test_capacity_answers_are_retried_three_times(tmp_path: Path, server: Server) -> None:
    server.answers = [(s, {"Retry-After": "0"}, "{}") for s in (429, 503, 408)]

    done, _ = run_step("gitlab", tmp_path, server)

    assert done.returncode == 0, done.stderr
    assert len(server.requests) == 4
    assert "sast accepted (HTTP 202)" in done.stdout
    run_key = re.compile(rb'name="run_key"\r\n\r\n(.*)\r\n')
    run_keys = {m.group(1) for r in server.requests if (m := run_key.search(r[2]))}
    assert run_keys == {b"11-22-all-sast"}


def test_retries_stop(tmp_path: Path, server: Server) -> None:
    server.answers = [(503, {"Retry-After": "0"}, "{}")] * 9

    done, _ = run_step("gitlab", tmp_path, server)

    assert done.returncode == 0
    assert len(server.requests) == 4
    assert "was not accepted (HTTP 503)" in done.stdout


@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_a_refusal_warns_with_the_problem_and_does_not_fail_the_job(
    ci: str, tmp_path: Path, server: Server
) -> None:
    problem = '{"type":"https://trustedoss.dev/problems/x","detail":"why"}'
    server.answers = [(409, {}, problem)]

    done, _ = run_step(ci, tmp_path, server, files=("sast.sarif", "iac.sarif"))

    assert done.returncode == 0, done.stderr
    assert "WARNING: BomLens Portal upload: sast was not accepted (HTTP 409) why\n" in done.stdout
    assert problem not in done.stdout
    assert len(server.requests) == 2, "the next file is still sent"


#: What a runner could read as a command, however it is written, and the key.
HOSTILE = "line1\n::set-output name=a::b\r\n\\n::error::x\x1b[0K ##[error]y ###[z " + BASELINE_KEY


def _one_line(done: subprocess.CompletedProcess[str], start: str) -> str:
    """The one output line from ``start``; no other line came from the answer."""
    output = done.stdout + done.stderr
    assert BASELINE_KEY not in output
    assert "\x1b" not in output and "##[" not in output
    lines = output.split("\n")
    assert not [li for li in lines if li.lstrip().startswith(("::", "line1"))], output
    (line,) = [li for li in lines if li.startswith(start)]
    return line


@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_a_refusal_shows_the_problem_on_one_line(ci: str, tmp_path: Path, server: Server) -> None:
    body = {
        "errors": [{"title": "nested", "detail": "nested"}],
        "title": 'Not "ok"',
        "detail": HOSTILE + "\n",
        "extra": "not shown",
    }
    server.answers = [(422, {}, json.dumps(body))]

    done, _ = run_step(ci, tmp_path, server)

    assert done.returncode == 0, done.stderr
    assert _one_line(done, "WARNING: BomLens Portal upload: sast was not") == (
        "WARNING: BomLens Portal upload: sast was not accepted (HTTP 422) "
        'Not "ok": line1 ::set-output name=a::b   n::error::x?[0K #[error]y #[z [masked]'
    )


@pytest.mark.parametrize("ci", CI_SYSTEMS)
@pytest.mark.parametrize(
    "body",
    [
        "<html>\n::error::x</html>",
        '["title", "detail"]',
        '{"title": 1, "detail": null}',
        '{"detail": {"reason": "nested"}}',
        '<p>{"title": "nested"}</p>',
        '{"errors": [{"title": "nested", "detail": "nested"}]}',
        '{"detail": "cut off ' + BASELINE_KEY,
        "",
    ],
)
def test_any_other_refusal_body_is_not_shown(
    ci: str, body: str, tmp_path: Path, server: Server
) -> None:
    server.answers = [(502, {}, body)]

    done, _ = run_step(ci, tmp_path, server)

    assert done.returncode == 0, done.stderr
    assert "WARNING: BomLens Portal upload: sast was not accepted (HTTP 502) \n" in done.stdout
    for part in ("nested", "::error", "cut off", BASELINE_KEY):
        assert part not in done.stdout + done.stderr


def test_a_long_problem_is_cut(tmp_path: Path, server: Server) -> None:
    server.answers = [(422, {}, json.dumps({"detail": "x" * 9000}))]

    done, _ = run_step("gitlab", tmp_path, server)

    assert f"(HTTP 422) {'x' * 300}\n" in done.stdout


RUN_ID = "0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55"
#: The three copies are the same text (test_every_template_carries_the_same_
#: upload_block), so one shell each covers sh, dash and bash.
EVERY_SHELL = [
    pytest.param("github", ["bash", "-eo", "pipefail", "-c"], id="bash"),
    pytest.param("gitlab", ["sh", "-e", "-c"], id="sh"),
    pytest.param("jenkins", ["dash", "-xe", "-c"], id="dash"),
]


def _escaped(text: str) -> str:
    return "".join(f"\\u{ord(c):04X}" for c in text)


@pytest.mark.parametrize(("ci", "shell"), EVERY_SHELL)
def test_an_accepted_answer_is_one_line(
    ci: str, shell: list[str], tmp_path: Path, server: Server
) -> None:
    server.answers = [(200, {}, f'{{"run_id": "{RUN_ID}",\n "x": "{HOSTILE}"}}')]

    done, _ = run_step(ci, tmp_path, server, shell=shell)

    line = _one_line(done, "BomLens Portal upload: sast accepted")
    assert line == (
        f'BomLens Portal upload: sast accepted (HTTP 200) {{"run_id": "{RUN_ID}",  "x": '
        '"line1 ::set-output name=a::b   n::error::x [0K #[error]y #[z [masked]"}'
    )


@pytest.mark.parametrize(("ci", "shell"), EVERY_SHELL)
def test_an_accepted_answer_with_an_escaped_key_shows_the_run_only(
    ci: str, shell: list[str], tmp_path: Path, server: Server
) -> None:
    """The mask compares characters, and an escaped key has none of its own."""
    server.answers = [(202, {}, f'{{"run_id":"{RUN_ID}","x":"{_escaped("t")}{BASELINE_KEY[1:]}"}}')]

    done, _ = run_step(ci, tmp_path, server, shell=shell)

    line = _one_line(done, "BomLens Portal upload: sast accepted")
    assert line == f"BomLens Portal upload: sast accepted (HTTP 202) run {RUN_ID}"
    assert BASELINE_KEY[1:] not in done.stdout + done.stderr


@pytest.mark.parametrize(("ci", "shell"), EVERY_SHELL)
@pytest.mark.parametrize("lower", [False, True])
def test_a_refusal_masks_a_key_written_with_escapes(
    ci: str, shell: list[str], lower: bool, tmp_path: Path, server: Server
) -> None:
    text = "a " + _escaped(BASELINE_KEY[:9]) + BASELINE_KEY[9:] + _escaped(" \n\u20ac##[x")
    server.answers = [(422, {}, f'{{"detail": "{text.lower() if lower else text}"}}')]

    done, _ = run_step(ci, tmp_path, server, shell=shell)

    line = _one_line(done, "WARNING: BomLens Portal upload: sast was not")
    assert line.endswith("(HTTP 422) a [masked] ??#[x")
    assert BASELINE_KEY[1:] not in done.stdout + done.stderr


#: Bodies that are not the portal's answer to an accepted upload.
NOT_ACCEPTED = {
    "proxy page": HOSTILE,
    "html": "<html><body>Sign in</body></html>",
    "empty": "",
    "no run id": '{"status": "ok"}',
    "empty run id": '{"run_id": ""}',
    "run id null": '{"run_id": null, "detail": "nested"}',
    "nested run id": '{"data": {"run_id": "r"}}',
    "run id of other characters": '{"run_id": "::error::x"}',
    "cut after the run id": '{"run_id": "r", "status_url": "/v1/',
    "cut between fields": '{"run_id": "r",',
    "not closed": '{"run_id": "r", "ignored_fields": []',
    "in a page": '<p>{"run_id": "r"}</p>',
}


@pytest.mark.parametrize("status", [200, 202])
@pytest.mark.parametrize("name", NOT_ACCEPTED)
@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_a_success_status_without_a_run_id_is_not_accepted(
    ci: str, name: str, status: int, tmp_path: Path, server: Server
) -> None:
    server.answers = [(status, {}, NOT_ACCEPTED[name])]

    done, _ = run_step(ci, tmp_path, server, files=("sast.sarif", "iac.sarif"))

    assert done.returncode == 0, done.stderr
    assert (
        f"WARNING: BomLens Portal upload: sast was not accepted (HTTP {status}): "
        "no complete answer with a run id came back\n"
    ) in done.stdout
    assert "sast accepted" not in done.stdout
    assert BASELINE_KEY not in done.stdout + done.stderr and "Sign in" not in done.stdout
    # The next file is still sent, and its own answer counts.
    assert "iac accepted (HTTP 202)" in done.stdout


@pytest.mark.parametrize(("ci", "shell"), EVERY_SHELL)
def test_an_answer_that_breaks_off_is_not_accepted(
    ci: str, shell: list[str], tmp_path: Path, server: Server
) -> None:
    """curl has the status and a run id, and still says the transfer failed."""
    server.answers = [(200, {"Content-Length": "500"}, f'{{"run_id":"{RUN_ID}"}}')]

    done, _ = run_step(ci, tmp_path, server, shell=shell)

    assert done.returncode == 0, done.stderr
    assert "sast was not accepted (HTTP 200): no complete answer" in done.stdout
    assert "sast accepted" not in done.stdout


def _record_sleep(tmp_path: Path) -> tuple[Path, Path]:
    """A `sleep` that writes its argument down, found before the real one."""
    log = tmp_path / "slept"
    bin_dir = tmp_path / "sleep-bin"
    bin_dir.mkdir()
    (bin_dir / "sleep").write_text(f'#!/bin/sh\necho "$1" >> "{log}"\n')
    (bin_dir / "sleep").chmod(0o755)
    return bin_dir, log


@pytest.mark.parametrize(("ci", "shell"), EVERY_SHELL)
@pytest.mark.parametrize(
    ("header", "waited"),
    [
        ("08", "8"),
        ("0009", "9"),
        ("00", "0"),
        ("7", "7"),
        ("Wed, 21 Oct 2026 07:28:00 GMT", "10"),
        ("-5", "10"),
        ("1.5", "10"),
        ("0x10", "10"),
        (None, "10"),
        ("99999999999999999999999", "9999"),
        ("10000", "9999"),
    ],
)
def test_retry_after_is_read_as_whole_seconds(
    ci: str,
    shell: list[str],
    header: str | None,
    waited: str,
    tmp_path: Path,
    server: Server,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bin_dir, log = _record_sleep(tmp_path)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    server.answers = [(503, {"Retry-After": header} if header is not None else {}, "{}")]

    done, _ = run_step(ci, tmp_path, server, shell=shell, TRUSTEDOSS_UPLOAD_TIME_LIMIT="20000")

    assert done.returncode == 0, done.stderr
    assert log.read_text() == f"{waited}\n"
    assert "sast accepted (HTTP 202)" in done.stdout


def test_a_wait_past_the_time_limit_is_not_started(tmp_path: Path, server: Server) -> None:
    server.answers = [(503, {"Retry-After": "9" * 30}, "{}")]

    done, _ = run_step("gitlab", tmp_path, server)

    assert done.returncode == 0, done.stderr
    assert len(server.requests) == 1
    assert "was not accepted (HTTP 503)" in done.stdout


def test_an_unreachable_server_does_not_fail_the_job(tmp_path: Path) -> None:
    done, _ = run_step("gitlab", tmp_path, None, TRUSTEDOSS_API_URL="http://127.0.0.1:1")

    assert done.returncode == 0
    assert "was not accepted (HTTP 000)" in done.stdout


@pytest.mark.parametrize(
    "unset", ["TRUSTEDOSS_API_URL", "TRUSTEDOSS_PROJECT_ID", "TRUSTEDOSS_API_KEY"]
)
def test_nothing_is_sent_without_the_three_settings(
    unset: str, tmp_path: Path, server: Server
) -> None:
    done, _ = run_step("gitlab", tmp_path, server, **{unset: "", "TRUSTEDOSS_BASELINE_API_KEY": ""})

    assert done.returncode == 0
    assert "upload skipped" in done.stdout
    assert server.requests == []


def test_a_baseline_job_is_told_when_its_key_is_not_designated(
    tmp_path: Path, server: Server
) -> None:
    server.answers = [(202, {}, '{"run_id":"r","baseline_designated":false}')]

    done, _ = run_step("gitlab", tmp_path, server)

    assert "not a baseline upload key for sast" in done.stdout


def test_a_run_link_that_is_not_https_is_left_out(tmp_path: Path, server: Server) -> None:
    done, argv = run_step("jenkins", tmp_path, server, BUILD_URL="http://jenkins.local/1/")

    assert done.returncode == 0, done.stderr
    assert "--form-string ci_run_url= " in argv


@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_the_reported_fields_are_sent_only_when_set(
    ci: str, tmp_path: Path, server: Server
) -> None:
    """Unit 3-09: an older server lists every field it does not know, so an
    unset value is not sent at all, not even empty."""
    done, argv = run_step(ci, tmp_path / "unset", server)
    assert done.returncode == 0, done.stderr
    assert "service=" not in argv and "environment=" not in argv

    done, argv = run_step(
        ci,
        tmp_path / "set",
        server,
        TRUSTEDOSS_SERVICE="payments api",
        TRUSTEDOSS_ENVIRONMENT="production",
    )
    assert done.returncode == 0, done.stderr
    assert "--form-string service=payments api " in argv
    assert "--form-string environment=production " in argv
    # Still before the file part, which the server wants last.
    assert argv.index("environment=production") < argv.index("sarif=@")


def test_no_result_file_is_a_warning(tmp_path: Path, server: Server) -> None:
    done, _ = run_step("gitlab", tmp_path, server, files=())

    assert done.returncode == 0
    assert "no <check_type>.sarif file" in done.stdout
    assert server.requests == []


def baseline_job(gitlab: dict[str, Any]) -> dict[str, Any]:
    job: dict[str, Any] = gitlab[".trustedoss-sarif-baseline"]
    return job


def test_gitlab_does_not_upload_from_a_checkout(tmp_path: Path, server: Server) -> None:
    """A runner older than 17.3 ignores the empty strategy and checks out, so
    a committed result file would sit where the artifacts go."""
    (tmp_path / "work" / ".git").mkdir(parents=True)

    done, _ = run_step("gitlab", tmp_path, server)

    assert done.returncode == 0, done.stderr
    assert "upload skipped: the job has a checkout" in done.stdout
    assert server.requests == []


def test_waiting_stays_within_the_time_limit(tmp_path: Path, server: Server) -> None:
    server.answers = [(503, {"Retry-After": "100"}, "{}")] * 4

    done, _ = run_step("gitlab", tmp_path, server, TRUSTEDOSS_UPLOAD_TIME_LIMIT="20")

    assert done.returncode == 0, done.stderr
    assert len(server.requests) == 1
    assert "was not accepted (HTTP 503)" in done.stdout


def test_nothing_is_sent_after_the_time_limit(tmp_path: Path, server: Server) -> None:
    done, _ = run_step("gitlab", tmp_path, server, TRUSTEDOSS_UPLOAD_TIME_LIMIT="0")

    assert done.returncode == 0, done.stderr
    assert "time limit reached, sast was not sent" in done.stdout
    assert server.requests == []


def test_an_http_url_is_warned_about(tmp_path: Path, server: Server) -> None:
    done, argv = run_step("gitlab", tmp_path, server)

    assert "the API key travels unencrypted" in done.stdout
    # `-q` only works as the first argument: no curlrc can add to the call.
    assert argv.startswith("-q ")


@pytest.mark.parametrize(
    "locale_root",
    ["docs-site/docs", "docs-site/i18n/ko/docusaurus-plugin-content-docs/current"],
)
def test_the_guide_gives_scanner_jobs_the_upload_jobs_rules(locale_root: str) -> None:
    """`.post` jobs alone create no pipeline."""
    guide = (repo_root() / locale_root / "ci-integration" / "sarif-upload.md").read_text(
        encoding="utf-8"
    )
    blocks = re.findall(r"```yaml\n(.*?)```", guide, re.DOTALL)
    example = yaml.safe_load(next(b for b in blocks if "trusca-sarif:" in b))
    gitlab = yaml.safe_load(read_template("gitlab-ci.yml"))
    wanted = {
        rule["if"]
        for name in (".trustedoss-sarif", ".trustedoss-sarif-baseline")
        for rule in gitlab[name]["rules"]
    }
    assert {rule["if"] for rule in example["sast"]["rules"]} == wanted


def test_the_check_types_are_the_server_vocabulary() -> None:
    from models.security_check_vocab import CHECK_TYPE_VALUES

    loop = re.search(r"for check in ([a-z_ ]+); do", read_template("sarif-upload.sh"))
    assert loop is not None
    assert set(loop.group(1).split()) == set(CHECK_TYPE_VALUES)


def test_ci_wiring_the_contract_requires() -> None:
    """The parts around the shell, which no test here can execute."""
    github_text = read_template("github-actions-sarif.yml.example")
    github = yaml.safe_load(github_text)
    assert github["concurrency"]["cancel-in-progress"] is False
    job = github["jobs"]["security-checks"]
    assert "'trusca-baseline' || 'trusca-upload'" in job["environment"]
    assert job["permissions"] == {"contents": "read", "actions": "read"}
    upload = upload_step(job["steps"])
    assert upload["name"] == UPLOAD_STEP_NAMES[0]
    assert upload["if"] == "always() && steps.prepare.outcome == 'success'"
    assert any(s.get("id") == "prepare" for s in job["steps"])
    assert upload["continue-on-error"] is True
    assert "pull_request" not in upload["env"]["TRUSTEDOSS_BASELINE_JOB"]
    # Only the upload step sees the keys.
    assert github_text.count("secrets.TRUSTEDOSS_") == 2
    for step in job["steps"]:
        if "uses" in step:
            assert re.search(r"@[0-9a-f]{40}$", step["uses"]), step["uses"]

    gitlab = yaml.safe_load(read_template("gitlab-ci.yml"))
    upload_job = gitlab[".trustedoss-sarif"]
    assert upload_job["stage"] == ".post"
    assert upload_job["allow_failure"] is True
    assert re.search(r":\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$", upload_job["image"])
    assert gitlab[".trustedoss-sca"]["image"] == upload_job["image"]
    # Only this pipeline's artifacts are in the directory.
    assert upload_job["variables"]["GIT_STRATEGY"] == "empty"
    assert upload_job["cache"] == []
    assert "variables" in baseline_job(gitlab)
    assert "GIT_STRATEGY" not in baseline_job(gitlab)["variables"]
    assert [r["when"] for r in upload_job["rules"]] == ["always"]
    baseline = gitlab[".trustedoss-sarif-baseline"]
    assert baseline["resource_group"]
    assert baseline["rules"] == [
        {"if": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH", "when": "always"}
    ]

    jenkins = read_template("Jenkinsfile.example")
    assert "disableConcurrentBuilds()" in jenkins
    assert (
        "!env.CHANGE_ID && !env.TAG_NAME && env.BRANCH_NAME == env.TRUSTEDOSS_DEFAULT_BRANCH"
        in jenkins
    )
    # The baseline credential is bound inside catchError, and a failure there
    # still leaves the ordinary upload.
    wrapped = jenkins[jenkins.index("catchError(buildResult: 'SUCCESS'") :]
    assert wrapped.index("withCredentials") < wrapped.index("if (!sent)")
    assert "currentBuild.timeInMillis" in jenkins
    # A reused workspace is cleared before anything may be uploaded from it.
    assert jenkins.index("rm -rf trustedoss-sarif") < jenkins.index(
        "env.TRUSTEDOSS_SARIF_READY = 'true'"
    )


@pytest.mark.parametrize(
    "locale_root",
    [
        "docs-site/docs",
        "docs-site/i18n/ko/docusaurus-plugin-content-docs/current",
    ],
)
def test_the_guide_names_every_variable_a_user_sets(locale_root: str) -> None:
    guide = (repo_root() / locale_root / "ci-integration" / "sarif-upload.md").read_text(
        encoding="utf-8"
    )
    for name in (
        "TRUSTEDOSS_API_URL",
        "TRUSTEDOSS_PROJECT_ID",
        "TRUSTEDOSS_API_KEY",
        "TRUSTEDOSS_BASELINE_API_KEY",
        "TRUSTEDOSS_BASELINE_CREDENTIAL",
        "TRUSTEDOSS_DEFAULT_BRANCH",
        "TRUSTEDOSS_SCAN_TARGET",
        "TRUSTEDOSS_UPLOAD_TIME_LIMIT",
    ):
        assert name in guide, name


#: GitLab environment each job that reads a key declares, and so the scope a
#: user gives the variable.
GITLAB_ENVIRONMENTS = {
    ".trustedoss-sca": "trusca-upload",
    ".trustedoss-sarif": "trusca-upload",
    ".trustedoss-sarif-baseline": "trusca-baseline",
}


def test_every_gitlab_job_that_reads_a_key_declares_its_environment() -> None:
    """A scoped variable reaches only jobs that declare the environment, so a
    job left without one stops receiving the key."""
    gitlab = yaml.safe_load(read_template("gitlab-ci.yml"))
    reading = set()
    for name, job in gitlab.items():
        parent = gitlab.get(job.get("extends", ""), {})
        if "TRUSTEDOSS_API_KEY" in str(job.get("script", parent.get("script", ""))):
            reading.add(name)
    assert reading == set(GITLAB_ENVIRONMENTS)
    for name, environment in GITLAB_ENVIRONMENTS.items():
        assert gitlab[name]["environment"] == {"name": environment, "action": "access"}, name


@pytest.mark.parametrize(
    ("locale_root", "keep_the_default"),
    [
        ("docs-site/docs", r"0\.25\.0 or earlier,? keep `\*`"),
        (
            "docs-site/i18n/ko/docusaurus-plugin-content-docs/current",
            r"0\.25\.0 이하에서는 `\*`로 (두십시오|둡니다)",
        ),
    ],
)
def test_the_guides_give_the_templates_environment_scopes(
    locale_root: str, keep_the_default: str
) -> None:
    root = repo_root() / locale_root / "ci-integration"
    sarif = (root / "sarif-upload.md").read_text(encoding="utf-8")
    for variable, job in (
        ("TRUSTEDOSS_API_KEY", ".trustedoss-sarif"),
        ("TRUSTEDOSS_BASELINE_API_KEY", ".trustedoss-sarif-baseline"),
    ):
        assert f"| `{variable}` | `{GITLAB_ENVIRONMENTS[job]}` |" in sarif, variable
    sca = (root / "gitlab-ci.md").read_text(encoding="utf-8")
    scope = GITLAB_ENVIRONMENTS[".trustedoss-sca"]
    # The guide recommends the default `*` and names the scope as the way to
    # narrow it, which older templates cannot take.
    setting = re.search(r"^- Environment scope: .*$", sca, re.MULTILINE)
    assert setting, "the guide no longer says which environment scope to set"
    assert f"`{scope}`" in setting.group(0), "the setting does not name the template's environment"
    assert re.search(keep_the_default, setting.group(0)), "0.25.0 or earlier must keep `*`"
    # The page copies no job body; it states that the template declares the scope's
    # environment with `action: access` (the template itself is asserted above).
    declares = re.search(r"`\.trustedoss-sca`[^\n]*`action: access`", sca)
    assert declares, "the guide does not say .trustedoss-sca declares the environment"
    assert f"`{scope}` " in sca[: declares.end()], "the guide does not name the scope"
