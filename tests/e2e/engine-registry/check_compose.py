# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A Maven and a Gradle project whose dependency needs a login, on the compose stack.

``golden-nightly.yml`` runs this on the runner, against the stack the golden
gate used, once the engine worker was started with the settings files in its
folder and a signing key.

* A scan of the registered repository's branch gets the files. With the login in
  them, the library only the repository's own POM names is in the SBOM; without
  it, the same scan does not find it.
* A pull request nobody confirmed and an uploaded archive, with the same content,
  do not get the files: no container has them, the library is not found, and the
  scan says why.
* A settings file that is not well-formed fails the scan before a container
  starts, and the message names the file and the line only.
* A Go project, whose module cache is read-only, leaves nothing behind either.
* The password is nowhere it should not be: container settings while a scan
  runs, the workspace while and after, logs, the database (audit log and scan
  metadata), SBOM downloads and the signature bundle. Each place is also
  checked for something that has to be there, so an empty capture fails.
* What is signed gets no entry in the public transparency log.

The password is made by the workflow for the run and is never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2] / "apps/backend/tests/e2e/golden")]

import registry_case as case  # noqa: E402
import run_golden as golden  # noqa: E402

API = os.environ["GOLDEN_API"]
FORMATS = ("cyclonedx-json", "cyclonedx-xml", "spdx-json", "spdx-tv")
#: Where a running scan has to keep the files (integrations/bomlens/registry_files.py).
COPIES = ".registry"
ROLES = ["gradle-properties", "maven-settings"]
BRANCH, PULL_REQUEST = "refs/heads/main", "refs/pull/12/merge"

failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        failures.append(what)


def output(*argv: str) -> bytes:
    return subprocess.run(argv, capture_output=True, check=True).stdout  # noqa: S603


# Hard links to the signed files, which are there for about a tenth of a second
# before the scan's end removes them. A link keeps the file, also while it is
# still being written. Runs as root until its standard input closes.
KEEP_SIGNED = """
import os, pathlib, select, sys
volume, kept = map(pathlib.Path, sys.argv[1:])
while not select.select([sys.stdin], [], [], 0.005)[0]:
    for scan in volume.iterdir():
        for name in ("cosign", "bomlens-verified"):
            try:
                for entry in os.scandir(scan / name):
                    link = kept / scan.name / name / entry.name
                    if entry.is_file(follow_symlinks=False) and not link.exists():
                        link.parent.mkdir(parents=True, exist_ok=True)
                        os.link(entry.path, link)
            except OSError:
                pass
"""


class Watch:
    """Containers' settings and copies of the workspace, taken while a scan runs."""

    def __init__(self, volume: Path, out: Path) -> None:
        self.volume, self.out = volume, out
        self.inspected: dict[str, bytes] = {}
        self._stop = threading.Event()
        self._threads = [
            threading.Thread(target=self._loop, args=(step,))
            for step in (self._inspect, self._copy)
        ]

    def _loop(self, step) -> None:
        while not self._stop.is_set():
            step()
            self._stop.wait(0.5)

    def _inspect(self) -> None:
        listed = output(
            "docker", "ps", "-aq", "--no-trunc",
            "--filter", "label=app.kubernetes.io/part-of=bomlens-engine",
        )
        for name in listed.decode().split():
            done = subprocess.run(  # noqa: S603
                ["docker", "inspect", name], capture_output=True, check=False
            )
            if done.returncode == 0:
                self.inspected[name] = done.stdout

    def _copy(self) -> None:
        # Without --delete: what a scan had for a moment stays in the copy.
        # Files come and go under it, so its exit code says nothing.
        subprocess.run(  # noqa: S603
            ["sudo", "rsync", "-a", f"{self.volume}/", f"{self.out}/"],
            capture_output=True, check=False,
        )

    def __enter__(self) -> Watch:
        self.out.mkdir(parents=True)
        # Beside the volume's own folder: a hard link cannot leave the disk.
        self.links = self.volume.parent / f"signed-{self.out.parent.name}"
        self._keeper = subprocess.Popen(  # noqa: S603
            ["sudo", "python3", "-c", KEEP_SIGNED, str(self.volume), str(self.links)],
            stdin=subprocess.PIPE,
        )
        for thread in self._threads:
            thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join()
        self._keeper.communicate()
        subprocess.run(  # noqa: S603
            ["sudo", "rsync", "-a", f"{self.links}/", f"{self.out}/"], check=False
        )


def files_under(folder: Path) -> dict[str, bytes]:
    subprocess.run(["sudo", "chmod", "-R", "a+rX", str(folder)], check=True)  # noqa: S603
    return {
        str(p.relative_to(folder)): p.read_bytes()
        for p in folder.rglob("*")
        if p.is_file() and not p.is_symlink()
    }


def may_hold_the_login(path: str) -> bool:
    """The scan's copies, and the engine containers' ``/tmp`` (Gradle's home)."""
    parts = Path(path).parts
    return COPIES in parts[1:2] or (parts[1:2] == ("bomlens",) and parts[2].startswith("tmp-"))


def search(place: str, files: dict[str, bytes], needles: dict[str, bytes]) -> None:
    hits = [hit for name, data in files.items() for hit in case.find(data, needles, name)]
    size = sum(len(d) for d in files.values())
    check(not hits, f"{place}: no password in {len(files)} item(s), {size} bytes")
    for hit in hits[:20]:
        print("        found in", hit)


def get(token: str, path: str) -> tuple[int, bytes]:
    status, body, _ = golden._req("GET", f"{API}{path}", token=token)
    return status, body


def from_git(token: str, name: str, project: Path) -> str:
    """A new project whose registered repository holds ``project``: on ``main``,
    and as pull request 12. ``git daemon`` serves ``GIT_ROOT`` (the workflow)."""
    repository = f"{name}-{uuid.uuid4().hex[:8]}.git"
    bare = Path(os.environ["GIT_ROOT"]) / repository
    git = ("git", "-c", "user.name=check", "-c", "user.email=check@example.invalid")
    for argv in (
        (*git, "-C", str(project), "init", "-q", "-b", "main"),
        (*git, "-C", str(project), "add", "-A"),
        (*git, "-C", str(project), "commit", "-q", "-m", "project"),
        (*git, "clone", "-q", "--bare", str(project), str(bare)),
        (*git, "-C", str(bare), "update-ref", PULL_REQUEST, "refs/heads/main"),
    ):
        output(*argv)
    status, answer, _ = golden._req(
        "POST", f"{API}/v1/projects", token=token,
        json_body={
            "team_id": golden._team(API, token), "name": f"login:{name}",
            "slug": repository.removesuffix(".git"), "visibility": "team",
            "git_url": f"{os.environ['GIT_URL']}/{repository}",
        },
    )
    assert status in (200, 201), answer
    return str(json.loads(answer)["id"])


def of_ref(ref: str) -> dict:
    return {"kind": "source", "metadata": {"ref": ref}}


def uploaded(token: str, name: str, project: Path) -> tuple[str, dict]:
    """A new project with ``project`` uploaded; its id and the body of a scan."""
    pid = golden._create_project(API, token, golden._team(API, token), name)
    body, ctype = golden._multipart_zip("upload", "p.zip", golden._zip_dir(project))
    status, answer, _ = golden._req(
        "POST", f"{API}/v1/projects/{pid}/source-archive", token=token, raw_body=body, ctype=ctype
    )
    assert status in (200, 201), answer
    request = {"source_type": "upload", "archive_id": json.loads(answer)["archive_id"]}
    return pid, {"kind": "source", "metadata": request}


def not_in_the_public_log(label: str, ended: str, metadata: dict) -> None:
    """The value is written before the signature: only a failed scan may lack it."""
    logged = metadata.get("signature_public_log")
    check(
        logged is False or (logged is None and ended == "failed"),
        f"{label}: no signature is in the public log ({logged})",
    )


def scan(token: str, kind: str, url: str, work: Path, volume: Path, login: bool,
         needles: dict[str, bytes]) -> None:
    label = f"{kind}, {'with' if login else 'without'} the login"
    print(f"\n== {label}", flush=True)
    folder = work / f"{kind}-{login}"
    case.PROJECTS[kind](folder / "project", url)
    pid, body = from_git(token, f"registry-{kind}", folder / "project"), of_ref(BRANCH)
    with Watch(volume, folder / "during") as watch:
        sid, ended, row, _ = golden._run_scan(API, token, pid, body)
    metadata = row.get("metadata") or row.get("scan_metadata") or {}
    run = metadata.get("scan_engine_run") or {}
    print("status", ended, "| run", (metadata.get("scan_engine") or {}).get("run_status"),
          "| stage 1 exit", run.get("stage1_exit_code"), "| files", run.get("registry_files"),
          "| degraded", json.dumps(metadata.get("stage_outcomes"))[:600])
    check(run.get("registry_files") == ROLES, f"{label}: the metadata names the roles")
    check(row.get("registry_login_withheld") is None, f"{label}: nothing was withheld")
    not_in_the_public_log(label, ended, metadata)

    status, sbom = get(token, f"/v1/projects/{pid}/sbom?format=cyclonedx-json")
    found = case.internal_components(json.loads(sbom)) if status == 200 else set()
    print("internal components:", sorted(found))
    if login:
        check(ended == "succeeded", f"{label}: the scan succeeded")
        check(case.TRANSITIVE in found, f"{label}: the transitive library is in the SBOM")
    else:
        check(case.TRANSITIVE not in found, f"{label}: the transitive library is not in the SBOM")
        degraded = (metadata.get("scan_engine") or {}).get("run_status") != "succeeded"
        check(ended == "failed" or degraded, f"{label}: the scan failed or is degraded")
        return

    inspected = {name[:12]: data for name, data in watch.inspected.items()}
    check(
        any(b"/bomlens-settings/" in data for data in inspected.values()),
        f"{label}: a container with the settings mounted was inspected",
    )
    search(f"{label}: container settings", inspected, needles)

    during = files_under(folder / "during")
    held = {n: d for n, d in during.items() if may_hold_the_login(n)}
    check(
        any(True for n, d in held.items() if COPIES in n for _ in case.find(d, needles)),
        f"{label}: the search finds the password in the scan's own copies",
    )
    logs = [n for n in during if n.endswith("bomlens-stage1.log")]
    check(bool(logs), f"{label}: bomlens-stage1.log was captured {logs[:2]}")
    search(f"{label}: bomlens-stage1.log", {n: during[n] for n in logs}, needles)
    search(
        f"{label}: the workspace during the scan, but for the copies and the containers' /tmp",
        {n: d for n, d in during.items() if n not in held},
        needles,
    )

    downloads = {}
    for name in FORMATS:
        status, downloads[name] = get(token, f"/v1/projects/{pid}/sbom?format={name}")
        check(status == 200 and case.TRANSITIVE.encode() in downloads[name], f"{label}: {name}")
    search(f"{label}: SBOM downloads", downloads, needles)
    # The bundle's members, from the workspace: a scan's end removes them there,
    # and the download answers 404 from then on.
    signed = {n: d for n, d in during.items() if "/cosign/" in n or "/bomlens-verified/" in n}
    # What each member is known to say, so the search below reads its real content:
    # the attestation names the scan, base64 in its envelope. A signature is bytes.
    for end, says in (("_bom.json", case.TRANSITIVE), (".sig", ""), (".intoto.jsonl", str(sid))):
        member = [d for n, d in signed.items() if n.endswith(end)]
        read = any(True for d in member for _ in case.find(d, case.forms("", says)))
        check(read, f"{label}: signature bundle: {end}")
    search(f"{label}: signature bundle", signed, needles)
    status, text = get(token, f"/v1/scans/{sid}/log")
    check(status == 200 and len(text) > 0, f"{label}: the scan log (HTTP {status})")
    search(f"{label}: scan log", {"log": text}, needles)
    search(f"{label}: the scan's row in the API", {"row": json.dumps(row).encode()}, needles)


def refused_scan(token: str, start: str, url: str, work: Path, volume: Path,
                 needles: dict[str, bytes]) -> None:
    """The project the login works for, from where nobody vouches for it."""
    label = f"maven, {start}, the login there and withheld"
    print(f"\n== {label}", flush=True)
    folder = work / f"refused-{start}"
    case.maven_project(folder / "project", url)
    if start == "upload":
        pid, body = uploaded(token, "registry-upload", folder / "project")
        reason = "uploaded_source"
    else:
        pid, body = from_git(token, "registry-request", folder / "project"), of_ref(PULL_REQUEST)
        reason = "change_request"
    with Watch(volume, folder / "during") as watch:
        sid, ended, row, _ = golden._run_scan(API, token, pid, body)
    metadata = row.get("metadata") or {}
    run = metadata.get("scan_engine_run") or {}
    print("status", ended, "| files", run.get("registry_files"), "| withheld",
          run.get("registry_files_withheld"), "| degraded",
          json.dumps(metadata.get("stage_outcomes"))[:600])
    check(run.get("registry_files") == [], f"{label}: the scan had no file")
    check(run.get("registry_files_withheld") == reason, f"{label}: the run says {reason}")
    check(row.get("registry_login_withheld") == reason, f"{label}: the scan's page says why")
    prep = (metadata.get("stage_outcomes") or {}).get("prep") or {}
    check(prep.get("reason") == "login_withheld", f"{label}: the prep stage is degraded")
    status, sbom = get(token, f"/v1/projects/{pid}/sbom?format=cyclonedx-json")
    found = case.internal_components(json.loads(sbom)) if status == 200 else set()
    check(case.TRANSITIVE not in found, f"{label}: the transitive library is not in the SBOM")
    status, text = get(token, f"/v1/scans/{sid}/log")
    check(b"Package registry login not passed" in text, f"{label}: the scan log says so ({status})")

    inspected = {name[:12]: data for name, data in watch.inspected.items()}
    check(bool(inspected), f"{label}: its containers were inspected")
    check(
        not any(b"/bomlens-settings/" in data for data in inspected.values()),
        f"{label}: no container had the settings mounted",
    )
    during = files_under(folder / "during")
    check(any(n.startswith(sid) for n in during), f"{label}: its workspace was captured")
    check(
        not [n for n in during if n.startswith(sid) and COPIES in Path(n).parts],
        f"{label}: its workspace never had a copy",
    )
    # Everywhere, the containers' /tmp included: this scan has no place for it.
    own = {n: d for n, d in during.items() if n.startswith(sid)}
    search(f"{label}: its workspace", own, needles)


def go_scan(token: str, work: Path, volume: Path) -> None:
    """Go makes its module cache read-only; the worker has to remove it alone."""
    print("\n== go, with the login", flush=True)
    folder = work / "go"
    shutil.copytree(Path(golden.__file__).parent / "fixtures" / "go", folder / "project")
    pid, body = from_git(token, "registry-go", folder / "project"), of_ref(BRANCH)
    with Watch(volume, folder / "during"):
        sid, ended, row, _ = golden._run_scan(API, token, pid, body)
    check(ended == "succeeded", f"go: the scan succeeded ({ended})")
    metadata = row.get("metadata") or row.get("scan_metadata") or {}
    run = metadata.get("scan_engine_run") or {}
    check(run.get("registry_files") == ROLES, "go: the scan had the files")
    not_in_the_public_log("go", ended, metadata)
    cache = output(
        "sudo", "find", str(folder / "during" / sid / "bomlens"), "-path", "*/tmp-*/pkg/mod/*",
        "-type", "d", "!", "-perm", "-200",
    ).decode().splitlines()
    check(bool(cache), f"go: read-only folders were in the containers' /tmp ({len(cache)})")
    # The task ends a moment after the scan does.
    deadline = time.time() + 30
    while True:
        left = output("sudo", "find", str(volume / sid), "-mindepth", "1", "-maxdepth", "1")
        names = sorted(Path(p).name for p in left.decode().splitlines())
        if names == ["scan.log"] or time.time() > deadline:
            break
        time.sleep(1)
    check(names == ["scan.log"], f"go: only the scan's log is left {names}")


def broken_settings(token: str, url: str, work: Path, volume: Path, settings: Path,
                    password: str, needles: dict[str, bytes]) -> None:
    """The password with an ``&`` after it, which Maven would quote in its error."""
    label = "maven, a broken settings.xml"
    print(f"\n== {label}", flush=True)
    folder = work / "broken"
    case.maven_project(folder / "project", url)
    # From the repository's branch: a scan that gets no login never reads the file.
    pid, body = from_git(token, "registry-broken", folder / "project"), of_ref(BRANCH)
    path = settings / "settings.xml"
    whole = path.read_text(encoding="utf-8")
    assert password in whole
    path.write_text(whole.replace(password, f"{password}&"), encoding="utf-8")
    try:
        with Watch(volume, folder / "during") as watch:
            sid, ended, row, _ = golden._run_scan(API, token, pid, body)
    finally:
        path.write_text(whole, encoding="utf-8")
    text = json.dumps(row)
    check(ended == "failed", f"{label}: the scan failed ({ended})")
    check(
        "settings.xml" in text and "line 1 is not well-formed XML" in text,
        f"{label}: the scan names the file and the line",
    )
    during = files_under(folder / "during")
    started = any(b"/bomlens-settings/" in data for data in watch.inspected.values())
    logs = [n for n in during if n.startswith(sid) and n.endswith("bomlens-stage1.log")]
    check(not started and not logs, f"{label}: no container was started {logs}")
    check(any(n.startswith(sid) for n in during), f"{label}: its workspace was captured")
    search(f"{label}: the workspace", during, needles)
    search(f"{label}: the scan's row in the API", {"row": text.encode()}, needles)


def require_offline_signing() -> None:
    """Stop before the first scan unless nothing it signs can be published."""
    found = output(
        "docker-compose", "exec", "-T", "worker-engine", "sh", "-c",
        "python -c 'from core.config import cosign_key_rekor_upload_enabled as upload, "
        "cosign_keyless as keyless; print(upload(), keyless())'; "
        "getent hosts rekor.sigstore.dev",
    ).decode().split()
    if found != ["False", "False", "127.0.0.1", "rekor.sigstore.dev"]:
        raise SystemExit(f"FAIL  the engine worker could publish what it signs: {found}")
    print("ok    signing is offline", found, flush=True)


def whole_installation(work: Path, volume: Path, needles: dict[str, bytes]) -> None:
    print("\n== the installation, after the scans", flush=True)
    after = work / "after"
    after.mkdir()
    subprocess.run(["sudo", "rsync", "-a", f"{volume}/", f"{after}/"], check=True)  # noqa: S603
    files = files_under(after)
    check(bool(files), "the workspace volume was copied")
    left = sorted(str(p.relative_to(after)) for p in after.rglob(COPIES))
    check(not left, f"no copy of the settings files is left {left}")
    # An uploaded archive is in the workspace too, and is not the kept source.
    kept = {n: d for n, d in files.items() if n.startswith("scan-sources/")}
    read = any(True for d in kept.values() for _ in case.find(d, {"text": case.DIRECT.encode()}))
    check(read, f"the kept sources are there and can be read {sorted(kept)[:3]}")
    search("the kept sources", kept, needles)
    search("the workspace after the scans", files, needles)

    dump = output(
        "docker-compose", "exec", "-T", "postgres", "sh", "-c",
        "pg_dump -U $POSTGRES_USER --data-only --inserts $POSTGRES_DB",
    )
    for expected in (b"INSERT INTO public.audit_logs", b"maven-settings"):
        check(expected in dump, f"the database dump has {expected.decode()}")
    search("the database", {"dump": dump}, needles)

    logs = {}
    for service in ("worker-engine", "backend", "celery-worker", "docker-socket-proxy"):
        logs[service] = output("docker-compose", "logs", "--no-color", service)
        check(bool(logs[service]), f"{service} has a log")
    engine = logs["worker-engine"]
    check(engine.count(b"bomlens_registry_files_in_use") == 1, "the start warning is there once")
    check(b"bomlens_registry_files_copied" in engine, "the log names the copied roles")
    check(engine.count(b"bomlens_registry_files_withheld") == 2, "the log has both refusals")
    check(b"bomlens_registry_files_left_behind" not in engine, "nothing was left behind")
    search("the services' logs", logs, needles)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True, help="the repository, as stage 1 reaches it")
    parser.add_argument("--settings", type=Path, required=True, help="the engine worker's folder")
    parser.add_argument("--volume", type=Path, required=True, help="the workspace volume's folder")
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    user, password = os.environ["REGISTRY_USER"], os.environ["REGISTRY_PASSWORD"]
    needles = case.forms(user, password)
    args.work.mkdir(parents=True)
    require_offline_signing()
    token = golden.login(API)
    for login in (True, False):
        # Read again for each scan, so the worker is not restarted in between.
        case.settings_files(args.settings, args.url, user, password if login else None)
        for kind in case.PROJECTS:
            scan(token, kind, args.url, args.work, args.volume, login, needles)
        if login:
            go_scan(token, args.work, args.volume)
            for start in ("pull request", "upload"):
                refused_scan(token, start, args.url, args.work, args.volume, needles)
            broken_settings(
                token, args.url, args.work, args.volume, args.settings, password, needles
            )
    time.sleep(3)
    whole_installation(args.work, args.volume, needles)
    print(f"\n{len(failures)} failure(s)")
    for what in failures:
        print("  -", what)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
