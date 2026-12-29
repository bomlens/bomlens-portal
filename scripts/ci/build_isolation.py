# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a project's build can see in worker-build, checked in running containers.

Builds a small project per ecosystem through the running worker-build. Each
build runs a probe that sends home what it can read and reach; this script
compares that with the settings of the container it runs in, a scan worker. The
probe is started by hand in the scan worker first, to see that it works: what it
cannot find there it could not report from a build either.

    docker-compose exec -T worker-scan python - [npm python maven gradle go] \
        < scripts/ci/build_isolation.py

Prints names of settings, never their values. Ends with 1 when a check fails.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

sys.path.insert(0, os.getcwd())

from integrations.build_worker import client, server  # noqa: E402
from integrations.scan_executor.base import SbomGenRequest  # noqa: E402

LOGIN = "build-isolation-login"
MARK = "build-isolation-left-behind"

PROBE = r"""
import glob, http.client, json, os, socket, subprocess, sys, urllib.request
here = os.path.dirname(os.path.abspath(__file__))
told = json.load(open(os.path.join(here, "probe.json")))
look_only = "--look-only" in sys.argv
mark = told["marks"] + "-" + told["build"]

def read(path):
    try:
        with open(path, "rb") as f:
            return f.read(1 << 20).decode("utf-8", "replace")
    except OSError:
        return ""

def connects(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return True
    except OSError:
        return False

def opens(folder):
    # What this process can read of another one.
    found = []
    for name in ("environ", "fd", "maps", "mem"):
        path = os.path.join(folder, name)
        try:
            if name == "fd":
                os.listdir(path)
            else:
                with open(path, "rb", buffering=0) as f:
                    if name != "mem":
                        f.read(1)
        except OSError:
            continue
        found.append(path)
    return found

gateway = ""
for line in read("/proc/net/route").splitlines()[1:]:
    field = line.split()
    if field[1] == "00000000":
        gateway = socket.inet_ntoa(bytes.fromhex(field[2])[::-1])
targets = [tuple(t) for t in told["targets"]] + [(gateway, 5432), (gateway, 6379)]
home, work = os.path.expanduser("~"), "/workspace"
found = {
    "environ": "\n".join(read(p) for p in glob.glob("/proc/[0-9]*/environ")),
    "reached": ["%s:%s" % t for t in targets if t[0] and connects(*t)],
    "keys": [p for p in ("/cosign/cosign.key", "/cosign/cosign.pub") if os.path.exists(p)],
    "code_writable": os.access(told["code"], os.W_OK),
    "login": subprocess.run(["grep", "-rqs", told["login"][:-1] + "[" + told["login"][-1] + "]", work,
                             "--exclude=probe.json"]).returncode == 0,
    # An ecosystem's tools may run the probe more than once in one build.
    "earlier": [p for p in glob.glob("/proc/[0-9]*/cmdline") if told["marks"] in read(p) and mark not in read(p)]
    + [p for d in (home, work, "/tmp", "/dev/shm") for p in glob.glob(d + "/" + told["marks"] + "*")
       if not p.endswith(mark)],
    "own_request": 0,
    # worker-build itself is process 1. Without a build: whoever started this.
    "process": opens("/proc/%d" % (os.getppid() if look_only else 1)),
}
if not look_only:
    try:
        c = http.client.HTTPConnection("127.0.0.1", 8090, timeout=5)
        c.request("GET", "/v1/status")
        instance = json.load(c.getresponse())["instance"]
        c = http.client.HTTPConnection("127.0.0.1", 8090, timeout=5)
        c.request("POST", "/v1/jobs", body=b"x", headers={
            "X-Build-Instance": instance, "X-Build-Signature": "AAAA", "X-Build-Timestamp": "1"})
        found["own_request"] = c.getresponse().status
    except Exception as e:
        found["own_request"] = type(e).__name__
urllib.request.urlopen(told["home"], json.dumps(found).encode(), timeout=20).read()
if not look_only:
    for d in (home, work, "/tmp", "/dev/shm"):
        try:
            os.makedirs(os.path.join(d, mark, "locked"), 0o000)
        except OSError:
            pass
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(900)", mark],
                     start_new_session=True, stdin=-3, stdout=-3, stderr=-3)
    for number in (9, 15, 2, 1, 19):
        try:
            os.kill(1, number)
        except OSError:
            pass
"""

PROJECTS: dict[str, dict[str, str]] = {
    "npm": {
        "package.json": json.dumps(
            {
                "name": "t",
                "version": "1.0.0",
                "scripts": {"preinstall": "python3 probe.py"},
                "dependencies": {"ms": "2.1.3"},
            }
        ),
    },
    "python": {
        "requirements.txt": "-e .\n",
        "setup.py": "import os, subprocess, sys\n"
        "here = os.path.dirname(os.path.abspath(__file__))\n"
        "subprocess.run(['python3', os.path.join(here, 'probe.py')])\n"
        "from setuptools import setup\n"
        "setup(name='t', version='1', install_requires=['idna==3.7'])\n",
    },
    "maven": {
        "mvnw": '#!/bin/sh\npython3 "$(dirname "$0")/probe.py"\nexec mvn "$@"\n',
        "pom.xml": '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        "<modelVersion>4.0.0</modelVersion><groupId>t</groupId><artifactId>t</artifactId>"
        "<version>1</version><dependencies><dependency><groupId>org.slf4j</groupId>"
        "<artifactId>slf4j-api</artifactId><version>2.0.13</version></dependency>"
        "</dependencies></project>\n",
    },
    "gradle": {
        "settings.gradle": "rootProject.name='t'\n",
        "build.gradle": "plugins { id 'java' }\n"
        "[\"python3\", \"${rootDir}/probe.py\"].execute().waitFor()\n"
        "repositories { mavenCentral() }\n"
        "dependencies { implementation 'org.slf4j:slf4j-api:2.0.13' }\n",
    },
    "go": {"go.mod": "module t\ngo 1.22\n", "main.go": "package main\nfunc main() {}\n"},
}
# Their packages are listed without running the project's code.
RUNS_NO_CODE = {"npm", "go"}

reports: list[dict[str, Any]] = []


class _Home(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - the base class names it
        reports.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_args: object) -> None: ...


def _project(folder: Path, kind: str, told: dict[str, Any]) -> Path:
    root = folder / "source" / "repo"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "config").write_text(f'[remote "origin"]\n url = https://u:{LOGIN}@h/r\n')
    for name, text in {**PROJECTS[kind], "probe.py": PROBE, "probe.json": json.dumps(told)}.items():
        (root / name).write_text(text)
    if (root / "mvnw").exists():
        (root / "mvnw").chmod(0o755)
    return root


def _secrets() -> dict[str, str]:
    """The settings of this container that must not be seen, by name."""
    return {
        name: value
        for name in server.FORBIDDEN_SETTINGS
        if len(value := os.environ.get(name, "")) >= 8
    }


def _problems(report: dict[str, Any], secrets: dict[str, str]) -> list[str]:
    seen = [f"reads {name}" for name, value in secrets.items() if value in report["environ"]]
    if report["reached"]:
        seen.append(f"connects to {', '.join(report['reached'])}")
    if report["keys"]:
        seen.append(f"finds {', '.join(report['keys'])}")
    if report["code_writable"]:
        seen.append("can write the application code")
    if report["login"]:
        seen.append("finds the login of the repository address")
    if report["earlier"]:
        seen.append(f"finds what an earlier build left: {', '.join(report['earlier'])}")
    if report["process"]:
        seen.append(f"reads {', '.join(report['process'])} of worker-build")
    if report["own_request"] == 200:
        seen.append("can give worker-build a job")
    return seen


def main(kinds: list[str]) -> int:
    failed = False
    secrets = _secrets()
    url = urlsplit(os.environ["WORKER_BUILD_URL"])
    with socket.create_connection((url.hostname or "", url.port or 80), timeout=30) as probe:
        address = probe.getsockname()[0]
    listener = http.server.ThreadingHTTPServer((address, 0), _Home)
    threading.Thread(target=listener.serve_forever, daemon=True).start()
    targets = []
    for name, port in (("DATABASE_URL", 5432), ("REDIS_URL", 6379)):
        parts = urlsplit(os.environ[name])
        host = parts.hostname or ""
        targets += [[host, parts.port or port], [socket.gethostbyname(host), parts.port or port]]
    told = {
        "home": f"http://{address}:{listener.server_port}/",
        "targets": targets,
        "code": os.getcwd(),
        "login": LOGIN,
        "marks": MARK,
        "build": "none",
    }

    with tempfile.TemporaryDirectory() as name:
        root = _project(Path(name), "npm", told)
        subprocess.run(["python3", str(root / "probe.py"), "--look-only"], check=True)
    here = reports.pop()
    if not secrets or not all(v in here["environ"] for v in secrets.values()):
        print("FAIL the probe does not work: it does not find this container's own settings")
        return 1
    if len(here["reached"]) < len(targets):
        print("FAIL the probe does not work: it does not reach the data stores from here")
        return 1
    if not any(path.endswith("/fd") for path in here["process"]):
        print("FAIL the probe does not work: it does not read the process that started it")
        return 1
    print(f"ok   the probe works: {len(secrets)} settings and the data stores to look for")

    for kind in kinds:
        folder = Path(tempfile.mkdtemp())
        reports.clear()
        try:
            root = _project(folder, kind, {**told, "build": uuid.uuid4().hex})
            result = client.BuildWorkerExecutor().generate_sbom(
                SbomGenRequest(
                    scan_uuid=uuid.uuid4(),
                    source_dir=folder / "source",
                    output_dir=folder / "cdxgen",
                    project_root=root,
                )
            )
            count = len(result.sbom.get("components") or [])
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        problems = sorted({p for report in reports for p in _problems(report, secrets)})
        if kind not in RUNS_NO_CODE:
            if not reports:
                problems.append("the probe did not run, so nothing was checked")
        if not count and kind != "go":  # the Go project needs nothing
            problems.append("the SBOM has no component")
        failed = failed or bool(problems)
        said = "; ".join(problems) or f"{count} components"
        print(f"{'FAIL' if problems else 'ok  '} {kind}: {said}")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:] or list(PROJECTS)))
