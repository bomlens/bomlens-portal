#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Re-record the BomLens fixtures that follow the pinned engine version.

``--check`` captures into a work folder and compares with the committed
fixtures, ignoring the fields that change on every run. Without it the captured
files replace the fixtures and the two PROVENANCE.md files are updated.

Exit status: 0 nothing differs (or the write succeeded), 1 ``--check`` found a
difference, 2 a case failed, degraded, or did not run, or an input is missing.

See scripts/bomlens/README.md for the input bundle.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.metadata
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import venv
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
LOCK_FILE = Path(__file__).with_name("recapture-inputs.lock.json")
GO_SOURCE = Path(__file__).with_name("recapture-inputs") / "go-vulndb"
GOLDEN = REPO / "apps/backend/tests/e2e/golden/fixtures"
FIXTURES = REPO / "apps/backend/tests/fixtures"
NETWORK = "bomlens-recapture"
STALE_DAYS = 12
MAX_AGE_DAYS = "9"
#: The Go vulnerability database is the snapshot inside the pinned image, so its
#: age says only when the capture runs. No limit keeps the step from degrading.
GO_VULNDB_MAX_AGE_DAYS = "36500"
CHILD_ENV = "BOMLENS_RECAPTURE_CHILD"

# --------------------------------------------------------------------------
# Pure parts: normalisation, comparison, the database dates, PROVENANCE
# --------------------------------------------------------------------------

#: JSON paths whose value changes on every run. ``*`` is any list item.
VOLATILE_PATHS: tuple[tuple[str, ...], ...] = (
    # SBOM
    ("serialNumber",),
    ("metadata", "timestamp"),
    ("annotations", "*", "timestamp"),
    # Trivy report
    ("CreatedAt",),
    ("ReportID",),
    # an image scan's report names the mktemp folder the image was unpacked
    # in, and Trivy derives each finding's fingerprint from that name
    ("Results", "*", "Vulnerabilities", "*", "Fingerprint"),
    # result manifest: run times, and the digests that follow from them
    ("run", "started_at"),
    ("run", "ended_at"),
    ("steps", "*", "started_at"),
    ("steps", "*", "ended_at"),
    ("outputs", "*", "sha256"),
    ("outputs", "*", "bytes"),
    # the database dates are shifted to the day of the capture
    ("data_sources", "trivy_db", "updated_at"),
    ("data_sources", "trivy_db", "downloaded_at"),
    # scancode
    ("headers", "*", "start_timestamp"),
    ("headers", "*", "end_timestamp"),
    ("headers", "*", "duration"),
)
_TEMP_NAME = re.compile(r"/tmp/(bomlens-[A-Za-z-]+)\.[A-Za-z0-9]{6}")
#: ``mktemp -d`` with its default template, as the image scan uses (1.15.16).
_MKTEMP_NAME = re.compile(r"/tmp/tmp\.[A-Za-z0-9]{10}\b")
#: cdxgen writes the day it ran into its annotation.
_ANNOTATION_DATE = re.compile(r"(document was created on )\w+day, \w+ \d{1,2}, \d{4}")
_VOLATILE = "<volatile>"


def normalise(document: Any, work_dirs: tuple[str, ...] = ()) -> Any:
    """``document`` with the volatile values and temporary paths replaced."""
    result = copy.deepcopy(document)
    for path in VOLATILE_PATHS:
        _blank(result, path)
    return _clean_strings(result, work_dirs)


def _blank(node: Any, path: tuple[str, ...]) -> None:
    head, rest = path[0], path[1:]
    if head == "*":
        if isinstance(node, list):
            for item in node:
                _blank(item, rest)
    elif isinstance(node, dict) and head in node:
        if rest:
            _blank(node[head], rest)
        elif node[head] is not None:
            node[head] = _VOLATILE


def _clean_strings(node: Any, work_dirs: tuple[str, ...]) -> Any:
    if isinstance(node, dict):
        return {key: _clean_strings(value, work_dirs) for key, value in node.items()}
    if isinstance(node, list):
        return [_clean_strings(value, work_dirs) for value in node]
    if isinstance(node, str):
        for folder in work_dirs:
            node = node.replace(folder, "<work>")
        node = _ANNOTATION_DATE.sub(r"\1<date>", node)
        node = _MKTEMP_NAME.sub("/tmp/tmp.<random>", node)
        return _TEMP_NAME.sub(r"/tmp/\1.<random>", node)
    return node


def differences(old: Any, new: Any, where: str = "$") -> list[str]:
    """One line for each place two decoded JSON documents differ."""
    if isinstance(old, dict) and isinstance(new, dict):
        lines: list[str] = []
        for key in sorted(old.keys() | new.keys()):
            here = f"{where}.{key}"
            if key not in new:
                lines.append(f"{here}: removed (was {_short(old[key])})")
            elif key not in old:
                lines.append(f"{here}: added {_short(new[key])}")
            else:
                lines.extend(differences(old[key], new[key], here))
        return lines
    if isinstance(old, list) and isinstance(new, list):
        lines = (
            []
            if len(old) == len(new)
            else [f"{where}: {len(old)} items became {len(new)}"]
        )
        for index, (left, right) in enumerate(zip(old, new, strict=False)):
            lines.extend(differences(left, right, f"{where}[{index}]"))
        return lines
    if old != new or type(old) is not type(new):
        return [f"{where}: {_short(old)} -> {_short(new)}"]
    return []


def _short(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return text if len(text) <= 80 else text[:77] + "..."


def engine_problems(committed: dict[str, Any], captured: dict[str, Any]) -> list[str]:
    """Degraded or failed steps and run states the committed manifest lacks."""

    def bad(manifest: dict[str, Any]) -> set[tuple[str, str, str | None]]:
        return {
            (step["id"], step["status"], step.get("reason"))
            for step in manifest.get("steps", [])
            if step["status"] in ("degraded", "failed")
        }

    problems = [
        f"step {name} is {status} ({reason})"
        for name, status, reason in sorted(bad(captured) - bad(committed), key=str)
    ]
    status = captured.get("run", {}).get("status")
    if status != "succeeded" and status != committed.get("run", {}).get("status"):
        problems.append(f"the run status is {status}")
    return problems


def capture_dates(
    metadata: dict[str, Any], now: datetime
) -> tuple[dict[str, Any], int]:
    """The database metadata for the fresh case, and the days it was moved.

    A database less than a day old is used as it is. An older archive is moved
    forward by whole days, so it stays under the engine's age limit and the
    stale copy is always exactly ``STALE_DAYS`` old.
    """
    age = now - _parse_time(metadata["UpdatedAt"])
    days = max(0, math.floor(age / timedelta(days=1)))
    return shift_dates(metadata, days), days


def shift_dates(metadata: dict[str, Any], days: int) -> dict[str, Any]:
    result = dict(metadata)
    for key in ("UpdatedAt", "NextUpdate", "DownloadedAt"):
        if key in result:
            moved = _parse_time(result[key]) + timedelta(days=days)
            result[key] = moved.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return result


def _parse_time(text: str) -> datetime:
    # Trivy writes nanoseconds; datetime takes microseconds.
    trimmed = re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00"))
    return datetime.fromisoformat(trimmed)


def _markers(name: str) -> tuple[str, str]:
    return f"<!-- recapture:begin {name} -->\n", f"<!-- recapture:end {name} -->"


def read_block(text: str, name: str) -> str:
    begin, end = _markers(name)
    if (
        text.count(begin) != 1
        or text.count(end) != 1
        or text.index(begin) > text.index(end)
    ):
        raise ValueError(f"PROVENANCE has no single {name!r} block")
    return text[text.index(begin) + len(begin) : text.index(end)]


def replace_block(text: str, name: str, body: str) -> str:
    old = read_block(text, name)
    begin, end = _markers(name)
    return text.replace(begin + old + end, f"{begin}{body.strip()}\n{end}")


def replace_with_history(text: str, name: str, body: str) -> str:
    """Put ``body`` in the block and keep the paragraph it replaces below it."""
    old = read_block(text, name).strip()
    if old.startswith(("They replace ", "Against ")):
        if old.startswith("They replace "):
            old = "Before that they replaced " + old.removeprefix("They replace ")
        else:
            old = "Earlier, against " + old.removeprefix("Against ")
    end = _markers(name)[1]
    return replace_block(text, name, body).replace(end, f"{end}\n\n{old}")


def change_summary(results: dict[str, list[str]], names: tuple[str, ...]) -> str:
    """The sentence(s) about how the captures differ from the ones replaced."""
    changed = [f"`{n}` ({len(results[n])} places)" for n in names if results.get(n)]
    if not changed:
        return (
            "Outside the run times, serial numbers, report IDs, database dates and "
            "output digests, nothing differs."
        )
    return (
        "Outside the run times, serial numbers, report IDs, database dates and output "
        f"digests, these cases differ: {', '.join(changed)}."
    )


# --------------------------------------------------------------------------
# Inputs
# --------------------------------------------------------------------------


class InputError(Exception):
    """An input is missing or does not match the lock file."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def bundle_hashes(bundle: Path) -> dict[str, dict[str, str]]:
    database = bundle / "trivy-db" / "db"
    proxy = bundle / "go-proxy"
    for needed in (database / "trivy.db", database / "metadata.json", proxy):
        if not needed.exists():
            raise InputError(f"missing input: {needed}")
    return {
        "trivy_db": {
            n: sha256_file(database / n) for n in ("trivy.db", "metadata.json")
        },
        # go's own lock files are not served and differ between downloads.
        "go_proxy": {
            p.relative_to(proxy).as_posix(): sha256_file(p)
            for p in sorted(proxy.rglob("*"))
            if p.is_file() and p.suffix != ".lock"
        },
    }


def check_bundle(bundle: Path, lock: dict[str, Any]) -> None:
    for section, files in bundle_hashes(bundle).items():
        if files != lock.get(section):
            wrong = sorted(set(files.items()) ^ set(lock.get(section, {}).items()))
            raise InputError(
                f"{section} does not match {LOCK_FILE.name} (first: {wrong[0][0]}). "
                "--update-lock records a new bundle."
            )


def git_show(repo: Path, spec: str) -> bytes:
    done = subprocess.run(
        ["git", "-C", str(repo), "show", spec], capture_output=True, check=False
    )
    if done.returncode != 0:
        raise InputError(f"missing input: {spec} in {repo}")
    return done.stdout


# --------------------------------------------------------------------------
# Capturing
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    name: str
    kind: str  # source, image or plan
    source: str = ""
    project: str = ""
    deep_license: bool = False
    stale: bool = False


CASES = (
    Case("image-os-licenses", "image", source="distroless"),
    Case("image-registry-alpine", "image", source="alpine"),
    Case("source-trivy-db", "source", source="node", project="node"),
    Case("source-trivy-db-stale", "source", source="node", project="node", stale=True),
    Case(
        "source-deep-license-trivy-db",
        "source",
        source="mixed",
        project="mixed",
        deep_license=True,
    ),
    Case("source-go-vulndb", "source", source="go", project="go"),
    Case("node-ok", "plan", source="node"),
    Case("node-mirror-prefix", "plan", source="node"),
    Case("android-unsupported", "plan", source="android"),
)
#: Files copied from a release, compared like a case.
COPIED = ("cdxgen-images.json", "engine-plan-1.json")
RESULT_CASES = tuple(c.name for c in CASES if c.kind != "plan")
PLAN_CASES = tuple(c.name for c in CASES if c.kind == "plan") + COPIED
KEPT_ROLES = ("sbom.cyclonedx", "vulnerabilities.trivy", "license-scan.scancode")


def committed_folder(root: Path, case: Case) -> Path:
    return root / ("bomlens-plan" if case.kind == "plan" else "bomlens") / case.name


def docker(*args: str) -> str:
    done = subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=False
    )
    if done.returncode != 0:
        raise RuntimeError(f"docker {args[0]} failed: {done.stderr.strip()[-300:]}")
    return done.stdout


class Session:
    def __init__(self, args: argparse.Namespace, work: Path, lock: dict[str, Any]):
        import bomlens_runner

        self.args, self.work, self.lock = args, work, lock
        self.images = bomlens_runner.release_images()
        self.platform = lock["platform"]
        self.extra_ca: Path | None = None
        if args.extra_ca:
            self.extra_ca = work / "ca" / "extra.pem"
            self.extra_ca.parent.mkdir()
            shutil.copyfile(args.extra_ca, self.extra_ca)
        self.databases = self._databases(args.bundle / "trivy-db" / "db")

    def _databases(self, source: Path) -> dict[bool, Path]:
        """The fresh (False) and the stale (True) Trivy cache folders."""
        archived = json.loads((source / "metadata.json").read_text(encoding="utf-8"))
        fresh, self.shifted_days = capture_dates(archived, datetime.now(UTC))
        self.database_updated = fresh["UpdatedAt"]
        folders = {}
        for stale, metadata in (
            (False, fresh),
            (True, shift_dates(fresh, -STALE_DAYS)),
        ):
            folder = self.work / ("trivy-stale" if stale else "trivy-fresh")
            (folder / "db").mkdir(parents=True)
            try:
                os.link(source / "trivy.db", folder / "db" / "trivy.db")
            except OSError:
                shutil.copyfile(source / "trivy.db", folder / "db" / "trivy.db")
            (folder / "db" / "metadata.json").write_text(
                json.dumps(metadata), encoding="utf-8"
            )
            folders[stale] = folder
        return folders

    def make_source(self, case: Case) -> Path:
        target = self.work / "src" / case.name
        if case.source == "node":
            shutil.copytree(GOLDEN / "node", target)
        elif case.source == "go":
            shutil.copytree(GO_SOURCE, target)
        elif case.source == "mixed":
            shutil.copytree(GOLDEN / "scancode-mixed-policy", target)
            lock_path = target / "package-lock.json"
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            del lock["packages"]["node_modules/lodash"]["license"]
            lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
            (target / "test").mkdir()
            (target / "test" / "package.json").write_text(
                json.dumps(
                    {
                        "name": "mixed-test",
                        "version": "1.0.0",
                        "devDependencies": {"mocha": "10.2.0"},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        else:
            fixture = self.lock["android_fixture"]
            for name in fixture["files"]:
                path = target / name
                path.parent.mkdir(parents=True, exist_ok=True)
                spec = f"{fixture['ref']}:{fixture['path']}/{name}"
                path.write_bytes(git_show(self.args.bomlens_repo, spec))
        return target

    def run_case(self, case: Case) -> Path:
        """Capture one case and return the folder the engine wrote."""
        return self.run_plan(case) if case.kind == "plan" else self.run_scan(case)

    def run_scan(self, case: Case) -> Path:
        from bomlens_runner import RunnerPolicy, Volume, run_image_scan, run_source_scan
        from bomlens_runner.docker import DockerBackend, DockerOptions

        scan_dir = self.work / "scans" / case.name
        scan_dir.mkdir(parents=True)
        database = self.databases[case.stale]
        age = {"BOMLENS_TRIVY_DB_MAX_AGE_DAYS": MAX_AGE_DAYS}
        stage1_env: dict[str, str] = {}
        stage2_env = dict(age)
        if case.deep_license:
            stage2_env |= {"LICENSE_REGISTRY": "true", "LICENSE_REGISTRY_BUDGET": "0"}
        proxy = None
        if case.source == "go":
            proxy = self.start_go_proxy()
            stage1_env = {"GOPROXY": f"http://{proxy}:8080", "GOSUMDB": "off"}
            stage2_env["BOMLENS_GO_VULNDB_MAX_AGE_DAYS"] = GO_VULNDB_MAX_AGE_DAYS
        try:
            policy = RunnerPolicy(
                images=self.images,
                workspace=Volume("workspace", self.work),
                trivy_db=Volume("trivy-db", database),
                uid=os.getuid(),
                gid=os.getgid(),
                stage1_env=stage1_env,
                stage2_env=stage2_env,
                image_env=age,
                extra_ca_file=self.extra_ca,
                deep_license=case.deep_license,
            )
            backend = DockerBackend(
                DockerOptions(
                    volume_strategy="bind",
                    workspace=str(self.work),
                    trivy_db=str(database),
                    egress_network=NETWORK,
                )
            )
            scan_id = hashlib.sha256(f"{self.work}/{case.name}".encode()).hexdigest()[
                :24
            ]
            if case.kind == "image":
                result = run_image_scan(
                    policy,
                    backend,
                    scan_id=scan_id,
                    target=self.lock["images"][case.source],
                    project="image",
                    version="1.0.0",
                    scan_dir=scan_dir,
                    on_log=self.log_to(scan_dir / "containers.log"),
                )
            else:
                result = run_source_scan(
                    policy,
                    backend,
                    scan_id=scan_id,
                    project=case.project,
                    version="1.0.0",
                    scan_dir=scan_dir,
                    source=self.make_source(case),
                    fetch_license=False,
                    on_log=self.log_to(scan_dir / "containers.log"),
                )
        finally:
            if proxy:
                docker("stop", proxy)
        return result.output_dir

    @staticmethod
    def log_to(path: Path):
        def write(stage: str, line: str) -> None:
            with path.open("a", encoding="utf-8") as handle:
                handle.write(f"{stage}: {line}\n")

        return write

    def start_go_proxy(self) -> str:
        """Serve the verified module cache to stage 1 on the capture network."""
        name = f"bomlens-recapture-goproxy-{os.getpid()}"
        served = self.work / "go-proxy"
        if not served.exists():
            shutil.copytree(self.args.bundle / "go-proxy", served)
        docker(
            "run",
            "--detach",
            "--rm",
            "--name",
            name,
            "--network",
            NETWORK,
            "--platform",
            self.platform,
            "--read-only",
            "--cap-drop",
            "ALL",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "--mount",
            f"type=bind,src={served},dst=/srv,readonly",
            "--entrypoint",
            "python3",
            self.images.engine.run_ref,
            "-m",
            "http.server",
            "8080",
            "--directory",
            "/srv",
        )
        return name

    def run_plan(self, case: Case) -> Path:
        source = self.make_source(case)
        out = self.work / "scans" / case.name / "out"
        tmp = self.work / "scans" / case.name / "tmp"
        out.mkdir(parents=True)
        tmp.mkdir()
        image = self.images.engine
        env = {
            "MODE": "PLAN",
            "PROJECT_NAME": "app",
            "PROJECT_VERSION": "1.0",
            "HOST_OUTPUT_DIR": "/host-output",
            "FETCH_LICENSE": "false",
            "BOMLENS_IMAGE_REF": image.ref,
            "BOMLENS_IMAGE_DIGEST": image.digest,
            "HOST_UID": str(os.getuid()),
            "HOST_GID": str(os.getgid()),
        }
        if case.name == "node-mirror-prefix":
            env["CDXGEN_IMAGE_PREFIX"] = "registry.example/mirror/cdxgen/"
        argv = [
            "run",
            "--rm",
            "--platform",
            self.platform,
            "--read-only",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            *[
                a
                for c in ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID")
                for a in ("--cap-add", c)
            ],
            "--security-opt",
            "no-new-privileges",
            "--mount",
            f"type=bind,src={source},dst=/src,readonly",
            "--mount",
            f"type=bind,src={out},dst=/host-output",
            "--mount",
            f"type=bind,src={tmp},dst=/tmp",
            "--workdir",
            "/host-output",
            *[a for k, v in env.items() for a in ("-e", f"{k}={v}")],
            image.run_ref,
        ]
        docker(*argv)
        return out

    def copied_file(self, name: str) -> bytes:
        if name == "cdxgen-images.json":
            return docker(
                "run",
                "--rm",
                "--platform",
                self.platform,
                "--network",
                "none",
                "--entrypoint",
                "cat",
                self.images.engine.run_ref,
                "/usr/local/lib/sbom/cdxgen-images.json",
            ).encode("utf-8")
        tag = "v" + self.args.runner_version.split(".post")[0]
        return git_show(self.args.bomlens_repo, f"{tag}:schemas/engine-plan-1.json")


def kept_files(case: Case, output: Path, committed: Path) -> list[str]:
    """The files of a capture the fixture keeps. A missing one is an error."""
    manifest = json.loads((output / "bomlens-result.json").read_text(encoding="utf-8"))
    names = {path.name for path in committed.iterdir()}
    names.add("bomlens-result.json")
    if case.kind != "plan":
        names |= {o["path"] for o in manifest["outputs"] if o["role"] in KEPT_ROLES}
    missing = sorted(n for n in names if not (output / n).is_file())
    if missing:
        raise RuntimeError(f"the engine wrote no {', '.join(missing)}")
    return sorted(names)


def compare_files(old: Path, new: bytes, work_dirs: tuple[str, ...]) -> list[str]:
    if not old.is_file():
        return [f"{old.name}: not in the fixtures"]
    before = normalise(json.loads(old.read_bytes()), work_dirs)
    after = normalise(json.loads(new), work_dirs)
    return [f"{old.name} {line}" for line in differences(before, after)]


# --------------------------------------------------------------------------
# PROVENANCE blocks
# --------------------------------------------------------------------------


def image_labels(image: str) -> dict[str, str]:
    return json.loads(
        docker("image", "inspect", "--format", "{{json .Config.Labels}}", image)
    )


def update_provenance(
    session: Session,
    root: Path,
    results: dict[str, list[str]],
    old_versions: dict[str, str],
) -> None:
    images, version = session.images, session.args.runner_version.split(".post")[0]
    labels = image_labels(images.engine.run_ref)
    revision = labels.get("org.opencontainers.image.revision", "unknown")[:8]
    contract = labels.get("com.sktelecom.sbom.engine-contract", "unknown")
    trivy = json.loads(
        (root / "bomlens/source-trivy-db/bomlens-result.json").read_text(
            encoding="utf-8"
        )
    )["tools"].get("trivy", "unknown")
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    shifted = (
        f", its dates moved {session.shifted_days} days forward for the capture"
        if session.shifted_days
        else ""
    )
    database = session.lock["trivy_db"]["trivy.db"]

    path = root / "bomlens/PROVENANCE.md"
    text = path.read_text(encoding="utf-8")
    text = replace_block(
        text,
        "images",
        "\n".join(
            [
                "| | |",
                "|---|---|",
                f"| Image | `{images.engine.ref}` |",
                f"| Digest | `{images.engine.digest}` (index; the {session.platform} manifest ran) |",
                f"| Deep-license image | `{images.deep_license.ref}` |",
                f"| Deep-license digest | `{images.deep_license.digest}` (index; the "
                f"{session.platform} manifest ran) |",
                f"| Source commit | image label `org.opencontainers.image.revision={revision}` "
                f"(engine contract `{contract}`) |",
                f"| Trivy in the image | {trivy} |",
                f"| Trivy database | schema 2, `UpdatedAt` {session.database_updated}, `trivy.db` "
                f"sha256 `{database}`{shifted} |",
            ]
        ),
    )
    text = replace_block(
        text,
        "captured",
        (
            "Used for `image-os-licenses`, `source-trivy-db`, `source-trivy-db-stale`,\n"
            "`image-registry-alpine`, `source-deep-license-trivy-db` and `source-go-vulndb`,\n"
            f"captured on {today} with `bomlens-runner` {session.args.runner_version} by\n"
            "`scripts/bomlens/recapture-fixtures.py`."
        ),
    )
    text = replace_with_history(
        text,
        "replaces",
        (
            f"They replace captures of the same cases from the `{old_versions['bomlens']}` "
            f"release. {change_summary(results, RESULT_CASES)}"
        ),
    )
    path.write_text(text, encoding="utf-8")

    path = root / "bomlens-plan/PROVENANCE.md"
    text = path.read_text(encoding="utf-8")
    previous = re.findall(r"sha256:[0-9a-f]{64}", read_block(text, "images"))
    command = read_block(text, "command")
    if previous:
        command = command.replace(previous[0], images.engine.digest)
    command = re.sub(
        r"(ghcr\.io/sktelecom/bomlens):[0-9][0-9.a-z-]*", rf"\1:{version}", command
    )
    text = replace_block(text, "command", command)
    text = replace_block(
        text,
        "images",
        "\n".join(
            [
                "| | |",
                "|---|---|",
                f"| Image | `{images.engine.ref}` (the BomLens v{version} release) |",
                f"| Index digest | `{images.engine.digest}` |",
                f"| Source commit | image label `org.opencontainers.image.revision={revision}`. "
                f"Image label `com.sktelecom.sbom.engine-contract={contract}` |",
                f"| Platform pulled | `{session.platform}` |",
            ]
        ),
    )
    text = replace_block(
        text,
        "captured",
        (
            "Every `bomlens-plan.json` and `bomlens-result.json` here is unedited output of\n"
            f"the published BomLens image, captured on {today} with a plain\n"
            "`docker run` (no compose) by `scripts/bomlens/recapture-fixtures.py`. Tests that\n"
            "need a hostile or broken plan copy a capture and change the copy\n"
            "(`tests/unit/integrations/bomlens/test_plan.py`)."
        ),
    )
    text = replace_with_history(
        text,
        "replaces",
        (
            f"Against the `{old_versions['bomlens-plan']}` captures these replaced: "
            f"{change_summary(results, PLAN_CASES)}"
        ),
    )
    path.write_text(text, encoding="utf-8")


def committed_version(root: Path, case_path: str) -> str:
    manifest = json.loads(
        (root / case_path / "bomlens-result.json").read_text(encoding="utf-8")
    )
    return manifest["engine"]["version"]


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument(
        "--runner-version", required=True, help="bomlens-runner version"
    )
    parser.add_argument(
        "--bundle", required=True, type=Path, help="input bundle folder"
    )
    parser.add_argument(
        "--bomlens-repo", type=Path, help="BomLens checkout with release tags"
    )
    parser.add_argument(
        "--check", action="store_true", help="compare, write no fixture"
    )
    parser.add_argument(
        "--update-lock", action="store_true", help="record the bundle's hashes"
    )
    parser.add_argument("--case", action="append", help="with --check: run only these")
    parser.add_argument(
        "--fixtures-root",
        type=Path,
        default=FIXTURES,
        help="the fixtures to compare with and write",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        help="a new folder for the captures; Docker must be able to mount it",
    )
    parser.add_argument(
        "--extra-ca", type=Path, help="CA bundle for a TLS-inspecting network"
    )
    args = parser.parse_args(argv)
    if not re.fullmatch(r"\d+\.\d+\.\d+(\.post\d+)?", args.runner_version):
        parser.error("--runner-version must be a release such as 1.15.7")
    names = [c.name for c in CASES] + list(COPIED)
    if args.case and (not args.check or set(args.case) - set(names)):
        parser.error(f"--case needs --check and one of: {', '.join(names)}")
    args.bundle = args.bundle.resolve()
    return args


def ensure_runner(version: str, argv: list[str]) -> None:
    """Run again in a throwaway environment when another version is asked for."""
    try:
        installed = importlib.metadata.version("bomlens-runner")
    except importlib.metadata.PackageNotFoundError:
        installed = None
    if installed == version:
        return
    if os.environ.get(CHILD_ENV):
        raise InputError(f"bomlens-runner {version} could not be installed")
    folder = Path(tempfile.mkdtemp(prefix=f"bomlens-runner-{version}-"))
    venv.create(folder, with_pip=True)
    python = str(folder / "bin" / "python")
    subprocess.run(
        [python, "-m", "pip", "install", "--quiet", f"bomlens-runner=={version}"],
        check=True,
    )
    os.execve(python, [python, __file__, *argv], {**os.environ, CHILD_ENV: "1"})


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        if args.update_lock:
            lock = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
            lock.update(bundle_hashes(args.bundle))
            LOCK_FILE.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
            print(f"updated {LOCK_FILE}")
            return 0
        if not args.bomlens_repo:
            raise InputError("missing input: --bomlens-repo")
        lock = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
        check_bundle(args.bundle, lock)
        ensure_runner(args.runner_version, argv)
        # The runner has no platform option; the docker CLI reads this one.
        os.environ["DOCKER_DEFAULT_PLATFORM"] = lock["platform"]
        if args.work_dir:
            args.work_dir.mkdir(parents=True)
            work = args.work_dir.resolve()
        else:
            base = Path.home() / ".cache/bomlens-portal/recapture-work"
            base.mkdir(parents=True, exist_ok=True)
            work = Path(
                tempfile.mkdtemp(
                    prefix=datetime.now(UTC).strftime("%m%dT%H%M%S-"), dir=base
                )
            )
        print(f"work folder: {work}")
        if (
            subprocess.run(
                ["docker", "network", "inspect", NETWORK],
                capture_output=True,
                check=False,
            ).returncode
            != 0
        ):
            docker("network", "create", NETWORK)
        session = Session(args, work, lock)
    except (InputError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return capture(session)


def capture(session: Session) -> int:
    args, work = session.args, session.work
    root = args.fixtures_root.resolve()
    captured = work / "captured"
    forbidden = [str(work)] + ([str(args.extra_ca.resolve())] if args.extra_ca else [])
    results: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    selected = set(args.case or [c.name for c in CASES] + list(COPIED))
    old_versions = {
        "bomlens": committed_version(root, "bomlens/source-trivy-db"),
        "bomlens-plan": committed_version(root, "bomlens-plan/node-ok"),
    }
    items: list[Case | str] = [c for c in CASES if c.name in selected]
    items += [n for n in COPIED if n in selected]
    for item in items:
        name = item if isinstance(item, str) else item.name
        print(f"capturing {name}", flush=True)
        try:
            if isinstance(item, str):
                files = {item: session.copied_file(item)}
                old_dir, new_dir = root / "bomlens-plan", captured / "bomlens-plan"
                problems: list[str] = []
            else:
                output = session.run_case(item)
                old_dir = committed_folder(root, item)
                new_dir = committed_folder(captured, item)
                files = {
                    n: (output / n).read_bytes()
                    for n in kept_files(item, output, old_dir)
                }
                problems = engine_problems(
                    json.loads((old_dir / "bomlens-result.json").read_bytes()),
                    json.loads(files["bomlens-result.json"]),
                )
            new_dir.mkdir(parents=True, exist_ok=True)
            lines: list[str] = []
            for filename, data in files.items():
                (new_dir / filename).write_bytes(data)
                if any(text.encode() in data for text in forbidden):
                    problems.append(f"{filename} records a local path")
                lines += compare_files(old_dir / filename, data, (str(work),))
            results[name] = lines
            if problems:
                errors[name] = "; ".join(problems)
        except Exception as exc:  # one failed case must not hide the others
            errors[name] = f"{type(exc).__name__}: {exc}"

    every = [c.name for c in CASES] + list(COPIED)
    print(f"\ncaptures: {captured}")
    for name in every:
        if name in errors:
            print(f"FAILED   {name}: {errors[name]}")
        elif name not in results:
            print(f"NOT RUN  {name}")
        elif results[name]:
            print(f"DIFFERS  {name}: {len(results[name])} places")
        else:
            print(f"SAME     {name}")
    for name, lines in results.items():
        if lines:
            print(f"\n--- {name}")
            print("\n".join(lines[:60]))
            if len(lines) > 60:
                print(f"... {len(lines) - 60} more")
    (work / "differences.json").write_text(
        json.dumps(results, indent=2), encoding="utf-8"
    )

    if errors or len(results) != len(every):
        print("\nnothing was written to the fixtures" if not args.check else "")
        return 2
    if args.check:
        return 1 if any(results.values()) else 0
    for folder in ("bomlens", "bomlens-plan"):
        shutil.copytree(captured / folder, root / folder, dirs_exist_ok=True)
    update_provenance(session, root, results, old_versions)
    print(f"\nwrote the fixtures and PROVENANCE.md under {root}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
