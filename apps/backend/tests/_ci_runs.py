# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Runs the SCA steps of the GitLab template, the Jenkins example and the
GitHub Action against a recording portal stub.

The shell comes out of the files a user copies. Each run returns what a user
would see (exit code, output) and what the portal received, with the values
that change from run to run (the stub's port, temporary file names, clock
times) replaced by fixed words, so two runs can be compared byte for byte.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import textwrap
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml  # type: ignore[import-untyped]  # PyYAML ships no stubs

# No pytest and nothing else of the backend: tools/ci-exit-codes/check.py
# loads this file by path on a CI runner that has only Python and PyYAML.


def repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "templates" / "gitlab-ci.yml").is_file():
            return parent
    raise FileNotFoundError("repository root not reachable: backend-only checkout")


def read_template(name: str) -> str:
    return (repo_root() / "templates" / name).read_text(encoding="utf-8")


KEY = "tos_abc_S3cr3t-value.1"
SHA = "0123456789abcdef0123456789abcdef01234567"
PR_HEAD_SHA = "fedcba9876543210fedcba9876543210fedcba98"
PORTAL = "http://portal.test"

#: A verdict answer of POST gate-verdicts, for status mode runs.
VERDICT: dict[str, Any] = {
    "id": "00000000-0000-0000-0000-0000000000a1",
    "project_id": "00000000-0000-0000-0000-0000000000b2",
    "commit_sha": SHA,
    "status_name": "bomlens-portal/app",
    "overall": "pass",
    "target_state": "success",
    "description": "All gates passed",
    "sha_source": "worker",
    "evidence_scan_id": None,
    "evidence_run_ids": [],
    "checks": [],
    "posted": True,
    "delivery_state": "posted",
    "reason": None,
    "created_at": "2026-12-20T00:00:00Z",
}


def verdict(**changes: Any) -> tuple[int, str]:
    return 201, json.dumps({**VERDICT, **changes})


@dataclass
class Request:
    step: str
    method: str
    path: str
    query: str
    headers: dict[str, str]
    body: str


@dataclass
class Portal:
    """Answers each call; ``answers[step]`` queues answers for one call."""

    url: str = ""
    requests: list[Request] = field(default_factory=list)
    answers: dict[str, list[tuple[int, str] | tuple[int, str, dict[str, str]]]] = field(
        default_factory=dict
    )
    defaults: dict[str, tuple[int, str]] = field(
        default_factory=lambda: {
            "trigger": (202, '{"id":"scan-1"}'),
            "status": (200, '{"status":"succeeded"}'),
            "gate": (200, '{"gate":"pass"}'),
            "sarif": (200, '{"version":"2.1.0","runs":[{"results":[]}]}'),
            "comment": (200, '{"status":"posted"}'),
            "verdict": verdict(),
        }
    )

    def answer(self, step: str) -> tuple[int, str, dict[str, str]]:
        queued = self.answers.get(step)
        found = queued.pop(0) if queued else self.defaults[step]
        if len(found) == 2:
            return found[0], found[1], {}
        return found  # type: ignore[return-value]

    def steps(self) -> list[str]:
        return [r.step for r in self.requests]

    def bodies(self, step: str) -> list[Any]:
        return [json.loads(r.body) for r in self.requests if r.step == step]


def _step_of(path: str) -> str:
    if path.endswith("/post-pr-comment"):
        return "comment"
    if path.endswith("/gate-result/sarif"):
        return "sarif"
    if path.endswith("/gate-result"):
        return "gate"
    if path.endswith("/gate-verdicts"):
        return "verdict"
    if path.endswith("/scans"):
        return "trigger"
    return "status"


@contextmanager
def running_portal() -> Iterator[Portal]:
    stub = Portal()

    class Handler(BaseHTTPRequestHandler):
        def _serve(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            parts = urlsplit(self.path)
            step = _step_of(parts.path)
            kept = ("Authorization", "Content-Type", "Accept")
            stub.requests.append(
                Request(
                    step=step,
                    method=self.command,
                    path=parts.path,
                    query=parts.query,
                    headers={k: self.headers[k] for k in kept if self.headers.get(k)},
                    body=body,
                )
            )
            status, text, headers = stub.answer(step)
            # "Stall": seconds to wait before answering, as a stuck proxy would.
            if headers.get("Stall"):
                time.sleep(float(headers["Stall"]))
            if status == 0:
                # Hang up without an answer, as an unreachable portal would.
                self.close_connection = True
                return
            self.send_response(status)
            # An empty Retry-After leaves the header out.
            if headers.get("Retry-After", "0"):
                self.send_header("Retry-After", headers.get("Retry-After", "0"))
            self.send_header("Content-Length", str(len(text.encode())))
            self.end_headers()
            self.wfile.write(text.encode())

        do_GET = do_POST = _serve

        def log_message(self, *_: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    stub.url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield stub
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# Scripts out of the files
# ---------------------------------------------------------------------------


def gitlab_script(template: str | None = None) -> str:
    """GitLab runs every `script` entry of the job in one shell."""
    job = yaml.safe_load(template or read_template("gitlab-ci.yml"))[".trustedoss-sca"]
    return "\n".join(job["script"])


JENKINS_STAGES = {
    "preflight": "stage('Preflight')",
    "trigger": "stage('Trigger TrustedOSS scan')",
    "status": "stage('Wait for scan to finish')",
    "gate": "stage('Evaluate gate')",
    "comment": "stage('Post PR comment')",
}


def jenkins_script(step: str, template: str | None = None) -> str:
    text = template or read_template("Jenkinsfile.example")
    start = text.index("'''\n", text.index(JENKINS_STAGES[step])) + len("'''\n")
    body = text[start : text.index("'''", start)].rstrip(" ")
    return textwrap.dedent(body).replace("\\\\", "\\")


def action_definition(text: str | None = None) -> dict[str, Any]:
    source = text or (repo_root() / "actions" / "scan" / "action.yml").read_text()
    loaded: dict[str, Any] = yaml.safe_load(source)
    return loaded


_EXPRESSION = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")


def _evaluate(expression: str, context: dict[str, str]) -> str:
    """The few expressions the action's `env` and `if` use: a dotted name,
    `a || b`, and `a == 'x'` joined by `&&`."""
    expression = expression.strip()
    if "&&" in expression:
        return str(all(_evaluate(p, context) == "true" for p in expression.split("&&"))).lower()
    if "||" in expression:
        for part in expression.split("||"):
            value = _evaluate(part, context)
            if value:
                return value
        return ""
    for op in ("!=", "=="):
        if op in expression:
            left, right = (p.strip() for p in expression.split(op, 1))
            same = _evaluate(left, context) == right.strip("'")
            return str(same if op == "==" else not same).lower()
    if expression.startswith("'") and expression.endswith("'"):
        return expression[1:-1]
    return context.get(expression, "")


def action_context(inputs: dict[str, str], github: dict[str, str]) -> dict[str, str]:
    """Inputs with the action's defaults, plus `github.*` values."""
    context: dict[str, str] = {}
    for name, spec in action_definition()["inputs"].items():
        context[f"inputs.{name}"] = str(spec.get("default", ""))
    context.update({f"inputs.{k}": v for k, v in inputs.items()})
    context.update({f"github.{k}": v for k, v in github.items()})
    return context


def read_outputs(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    found: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if "=" in line:
            name, value = line.split("=", 1)
            found[name] = value
    return found


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------


@dataclass
class Run:
    code: int
    stdout: str
    stderr: str
    files: dict[str, str]
    calls: list[str]


def _tools(tmp: Path) -> tuple[Path, Path]:
    real_curl = shutil.which("curl")
    assert real_curl, "curl is required"
    bin_dir = tmp / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    argv_log = tmp / "curl-argv"
    shim = bin_dir / "curl"
    # One NUL-ended record per call: `echo` would expand the `\\n` in `-w`.
    shim.write_text(f'#!/bin/sh\nprintf "%s\\0" "$*" >> "{argv_log}"\nexec "{real_curl}" "$@"\n')
    shim.chmod(0o755)
    return bin_dir, argv_log


def run_shell(
    shell: list[str], tmp: Path, env: dict[str, str], *, files: tuple[str, ...] = ()
) -> Run:
    bin_dir, argv_log = _tools(tmp)
    temp = tmp / "t"
    temp.mkdir(exist_ok=True)
    work = tmp / "work"
    work.mkdir(exist_ok=True)
    full = {
        "HOME": str(tmp / "home"),
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "TMPDIR": str(temp),
        "LC_ALL": "C",
    }
    full.update(env)
    done = subprocess.run(
        shell, cwd=work, env=full, capture_output=True, text=True, timeout=120, check=False
    )
    found = {}
    for name in files:
        path = Path(name) if os.path.isabs(name) else work / name
        found[path.name] = path.read_text() if path.exists() else "<absent>"
    calls = argv_log.read_text().split("\0")[:-1] if argv_log.exists() else []
    argv_log.unlink(missing_ok=True)
    return Run(done.returncode, done.stdout, done.stderr, found, calls)


def gitlab_environment(portal: Portal, **values: str) -> dict[str, str]:
    env = {
        "TRUSTEDOSS_API_URL": portal.url,
        "TRUSTEDOSS_API_KEY": KEY,
        "TRUSTEDOSS_PROJECT_ID": "project-1",
        "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_MERGE_REQUEST_IID": "7",
        "CI_PROJECT_PATH": "acme/app",
        "CI_COMMIT_REF_NAME": "feature/x",
        "CI_COMMIT_SHA": SHA,
        "CI_PIPELINE_ID": "11",
    }
    # The job's own `variables:` defaults, as GitLab sets them.
    job = yaml.safe_load(read_template("gitlab-ci.yml"))[".trustedoss-sca"]
    env.update({k: str(v) for k, v in job.get("variables", {}).items()})
    env["TRUSTEDOSS_POLL_INTERVAL"] = "0"
    env.update(values)
    return {k: v for k, v in env.items() if v is not None}


def run_gitlab(tmp: Path, portal: Portal, *, script: str | None = None, **values: str) -> Run:
    return run_shell(
        ["bash", "-eo", "pipefail", "-c", script or gitlab_script()],
        tmp,
        gitlab_environment(portal, **values),
        files=("trustedoss.env",),
    )


def jenkins_environment(portal: Portal, **values: str) -> dict[str, str]:
    env = {
        "TRUSTEDOSS_API_URL": portal.url,
        "TRUSTEDOSS_API_KEY": KEY,
        "TRUSTEDOSS_PROJECT_ID": "project-1",
        "TRUSTEDOSS_SCAN_KIND": "source",
        "TRUSTEDOSS_SCAN_ID": "scan-1",
        "TRUSTEDOSS_REF": "refs/pull/7/merge",
        "TRUSTEDOSS_POLL_TIMEOUT": "60",
        "TRUSTEDOSS_POLL_INTERVAL": "0",
        "CHANGE_ID": "7",
        "CHANGE_URL": "https://github.example.com/acme/app/pull/7",
        "GIT_COMMIT": SHA,
    }
    env.update(values)
    return env


def run_jenkins(
    step: str, tmp: Path, portal: Portal, *, template: str | None = None, **values: str
) -> Run:
    return run_shell(
        ["dash", "-xe", "-c", jenkins_script(step, template)],
        tmp,
        jenkins_environment(portal, **values),
    )


GITHUB_PULL_REQUEST = {
    "event_name": "pull_request",
    "ref": "refs/pull/7/merge",
    "sha": "1111111111111111111111111111111111111111",
    "repository": "acme/app",
    "event.pull_request.number": "7",
    "event.pull_request.head.sha": PR_HEAD_SHA,
    "event.pull_request.head.ref": "feature/x",
    "event.pull_request.head.repo.full_name": "acme/app",
}


def run_action(
    tmp: Path,
    portal: Portal,
    *,
    inputs: dict[str, str] | None = None,
    github: dict[str, str] | None = None,
    action: str | None = None,
    stop_after: str | None = None,
) -> tuple[Run, list[str]]:
    """Runs the composite's steps in order, as the runner would: a step's
    `if` is evaluated, `env` expressions are filled in, outputs carry over,
    and the first failing step stops the run. Returns the last run and the
    names of the steps that ran."""
    definition = action_definition(action)
    base_inputs = {"api-url": portal.url, "api-key": KEY, "project-id": "project-1"}
    base_inputs["poll-interval-seconds"] = "0"
    base_inputs.update(inputs or {})
    context = action_context(base_inputs, {**GITHUB_PULL_REQUEST, **(github or {})})
    ran: list[str] = []
    outputs_dir = tmp / "outputs"
    outputs_dir.mkdir(parents=True, exist_ok=True)
    summary = tmp / "summary"
    last = Run(0, "", "", {}, [])
    stdout = stderr = ""
    calls: list[str] = []
    for index, step in enumerate(definition["runs"]["steps"]):
        condition = step.get("if")
        if condition is not None and _evaluate(condition, context) != "true":
            continue
        env = {
            name: _EXPRESSION.sub(lambda m: _evaluate(m.group(1), context), str(value))
            for name, value in (step.get("env") or {}).items()
        }
        output = outputs_dir / f"{index}"
        env["GITHUB_OUTPUT"] = str(output)
        env["GITHUB_STEP_SUMMARY"] = str(summary)
        last = run_shell(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]], tmp, env
        )
        ran.append(step["name"])
        stdout += last.stdout
        stderr += last.stderr
        calls += last.calls
        if "id" in step:
            for name, value in read_outputs(output).items():
                context[f"steps.{step['id']}.outputs.{name}"] = value
        if last.code != 0 or step["name"] == stop_after:
            break
    files = {"summary": summary.read_text() if summary.exists() else "<absent>"}
    # What a workflow can read: the declared outputs. One that resolves to ""
    # reads the same as one that is not declared.
    declared = {
        name: _EXPRESSION.sub(lambda m: _evaluate(m.group(1), context), str(spec["value"]))
        for name, spec in definition["outputs"].items()
    }
    files["outputs"] = json.dumps({k: v for k, v in sorted(declared.items()) if v}, indent=1)
    return Run(last.code, stdout, stderr, files, calls), ran


# ---------------------------------------------------------------------------
# Comparing
# ---------------------------------------------------------------------------

_CLOCK = re.compile(r"\[\d\d:\d\d:\d\d\]")
#: A temporary file: its directory depends on the system (macOS `mktemp`
#: ignores TMPDIR), its name on chance.
_TEMP = re.compile(r"[^\s'\"]*/tmp\.[A-Za-z0-9]+")
#: A percent escape: curl 7.81 (ubuntu-22.04) writes `%2F`, curl 8 `%2f`. Both mean
#: the same byte (RFC 3986 2.1), so the recording keeps the upper case.
_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
#: curl's own error line: the wording after the code changes between versions.
_CURL_ERROR = re.compile(r"^curl: \((\d+)\) .*$", re.M)


def normalize(text: str, portal: Portal, tmp: Path) -> str:
    text = text.replace(portal.url, PORTAL).replace(str(tmp), "<tmp>")
    text = text.replace(str(tmp.resolve()), "<tmp>")
    text = _CURL_ERROR.sub(r"curl: (\1) <message>", text)
    return _TEMP.sub("<temp>/tmp.X", _CLOCK.sub("[hh:mm:ss]", text))


def record(run: Run, portal: Portal, tmp: Path, ran: list[str] | None = None) -> dict[str, Any]:
    """What a golden file holds for one run."""

    def n(text: str) -> str:
        return normalize(text, portal, tmp)

    return {
        "code": run.code,
        "stdout": n(run.stdout),
        "stderr": n(run.stderr),
        "files": {k: n(v) for k, v in sorted(run.files.items())},
        "curl": [n(c) for c in run.calls],
        "requests": [
            {
                "method": r.method,
                "path": r.path,
                "query": _ESCAPE.sub(lambda m: m.group(0).upper(), r.query),
                "headers": r.headers,
                "body": r.body,
            }
            for r in portal.requests
        ],
        **({"steps": ran} if ran is not None else {}),
    }
