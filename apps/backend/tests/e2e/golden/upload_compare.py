# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Upload path comparison: the engine's scan and the upload of its own SBOM.

Scans one container image with the BomLens engine, takes the original SBOM
the engine wrote (kept as the scan's ``sbom_cyclonedx`` artifact on the
worker's workspace volume; ``GET /sbom`` regenerates a file from the stored
components, so it cannot stand in for it), uploads that file with
``sbom-ingest`` to a second project, and compares the two projects. With
``BOMLENS_FORMAT_COMPAT_ENABLED`` on they must be the same: the Go standard
library is ``pkg:golang/stdlib`` in both, no ``pkg:github/golang/go`` is
stored, the scan target is not a component, the other purls are the same, and
the standard library's findings (CVE, name, version) are the same and not
empty. Other differences in findings are written to the summary, not failed.

Runs on the CI runner next to the stack (it reads the artifact with
``docker exec``); stdlib only, like run_golden.py. Not a baseline case: it
compares two results of one run with each other.

    python upload_compare.py --api http://localhost:8000 \\
        --image docker.io/library/traefik:v3.2.0@sha256:... --out golden-upload-compare
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import run_golden as rg

NEW_STDLIB_PREFIX = "pkg:github/golang/go@"
STDLIB_PREFIX = "pkg:golang/stdlib@"
SCAN_TARGET_MARK = "bomlens:scan-target"
#: The engine path stores no component of these types that has no purl
#: (``tasks.bomlens_result._NON_PACKAGE_TYPES``); an upload keeps them.
NON_PACKAGE_TYPES = ("file", "operating-system")
#: Attempts at a scan whose kept SBOM the copy loop did not catch.
ATTEMPTS = 2
# Containers that may hold the kept copy: the engine worker runs the task and
# shares the workspace volume with the in-process worker.
CANDIDATE_SERVICES = ("worker-engine", "celery-worker", "backend")
KEEP_DIR = "/tmp/golden-keep"
# Copies every kept SBOM it sees to KEEP_DIR, every 0.05 s for about 30
# minutes: to a temporary name first and then renamed, so a reader never sees
# half a file, and a file already copied is skipped. The scan task removes its
# workspace when it ends, and a container scan's kept SBOM is gone by the time
# the API reports the scan, so the file has to be taken while the task runs.
_SNIFFER = (
    f"mkdir -p {KEEP_DIR}; i=0; while [ $i -lt 36000 ]; do "
    "for f in /tmp/trustedoss/*/bomlens-verified/*_bom.json; do "
    'b=$(basename "$f"); '
    f'[ -f "$f" ] && [ ! -e {KEEP_DIR}/$b ] && cp "$f" {KEEP_DIR}/.$b.tmp 2>/dev/null '
    f"&& mv {KEEP_DIR}/.$b.tmp {KEEP_DIR}/$b; done; "
    "sleep 0.05; i=$((i+1)); done"
)


def _container(service: str) -> str | None:
    out = subprocess.run(
        ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.service={service}"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.split()
    return out[0] if len(out) == 1 else None


def start_sniffers() -> list[str]:
    """Start the copy loop in every worker container; returns the services reached."""
    started = []
    for service in CANDIDATE_SERVICES:
        cid = _container(service)
        if cid:
            subprocess.run(["docker", "exec", "-d", cid, "sh", "-c", _SNIFFER], check=True)
            started.append(service)
    return started


def artifact_row(scan_id: str) -> tuple[str, str]:
    """``storage_path`` and ``sha256`` of the scan's ``sbom_cyclonedx`` artifact row."""
    pg = _container("postgres")
    if not pg:
        raise RuntimeError("no single running postgres container")
    query = (
        "select storage_path || '|' || coalesce(sha256, '') from scan_artifacts "
        f"where scan_id = '{uuid.UUID(scan_id)}' and kind = 'sbom_cyclonedx'"
    )
    out = subprocess.run(
        [
            "docker", "exec", pg, "psql",
            "-U", os.getenv("POSTGRES_USER", "trustedoss"),
            "-d", os.getenv("POSTGRES_DB", "trustedoss"),
            "-tAc", query,
        ],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    rows = [r for r in out.stdout.split("\n") if r.strip()]
    if out.returncode != 0 or len(rows) != 1:
        raise RuntimeError(
            "no single sbom_cyclonedx artifact row: "
            f"rc={out.returncode} {out.stderr[:200]!r} {rows}"
        )
    path, _, digest = rows[0].strip().partition("|")
    return path, digest


class NoCopy(RuntimeError):
    """The copy loop did not catch the kept SBOM (or caught a different file)."""


def read_original(path: str, digest: str) -> bytes:
    """The kept SBOM the copy loop took, checked against the artifact row's sha256."""
    name = Path(path).name
    if not digest:
        raise NoCopy(f"the artifact row of {name} has no sha256 to check the copy against")
    problems = []
    for service in CANDIDATE_SERVICES:
        cid = _container(service)
        if not cid:
            problems.append(f"{service}: no container")
            continue
        out = subprocess.run(
            ["docker", "exec", cid, "cat", f"{KEEP_DIR}/{name}"], capture_output=True, check=False
        )
        if out.returncode != 0 or not out.stdout:
            problems.append(f"{service}: no copy ({out.returncode})")
        elif hashlib.sha256(out.stdout).hexdigest() != digest:
            problems.append(f"{service}: copy does not match sha256 {digest[:12]}")
        else:
            return out.stdout
    raise NoCopy(f"cannot read the kept SBOM {name}: {'; '.join(problems)}")


def _components(api: str, token: str, pid: str) -> list[dict]:
    items: list[dict] = []
    while True:
        s, b, _ = rg._req(
            "GET", f"{api}/v1/projects/{pid}/components?limit=500&offset={len(items)}", token=token
        )
        if s != 200:
            raise RuntimeError(f"components failed {s}: {b[:160]!r}")
        body = json.loads(b)
        got = body.get("items", [])
        items += got
        if not got or len(items) >= (body.get("total") or 0):
            return items


def _walk(components: list) -> list[dict]:
    out: list[dict] = []
    for c in components or []:
        if isinstance(c, dict):
            out.append(c)
            out += _walk(c.get("components") or [])
    return out


def _is_target(c: dict) -> bool:
    return any(
        isinstance(p, dict) and p.get("name") == SCAN_TARGET_MARK and p.get("value") == "true"
        for p in c.get("properties") or []
    )


def excluded_names(original: dict) -> set[str]:
    """Names of the file and operating-system components the SBOM has without a purl."""
    return {
        str(c.get("name"))
        for c in _walk(original.get("components") or [])
        if c.get("type") in NON_PACKAGE_TYPES and not c.get("purl")
    }


def _key(component: dict, skipped: set[str]) -> str | None:
    """What a stored component is compared by, or ``None`` when it is not compared.

    A purl is compared without its qualifiers (``?arch=...&distro=...``): the
    engine path stores a container's purls without them and an upload keeps
    them. A component without a purl that the engine path never stores (a file
    or the operating system, named in ``skipped``) is counted and left out;
    any other component without a purl is compared by its name.
    """
    purl = component.get("purl")
    if isinstance(purl, str) and purl.startswith("pkg:"):
        return purl.split("?", 1)[0]
    if str(component.get("name")) in skipped:
        return None
    return f"name:{component.get('name')}"


def _ingest(api: str, token: str, pid: str, data: bytes) -> str:
    boundary = f"----golden{uuid.uuid4().hex}"
    body = (
        (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="sbom"; filename="bom.cdx.json"\r\n'
            "Content-Type: application/json\r\n\r\n"
        ).encode()
        + data
        + f"\r\n--{boundary}--\r\n".encode()
    )
    s, b, _ = rg._req(
        "POST",
        f"{api}/v1/projects/{pid}/sbom-ingest",
        token=token,
        raw_body=body,
        ctype=f"multipart/form-data; boundary={boundary}",
    )
    if s not in (200, 201, 202):
        raise RuntimeError(f"sbom-ingest failed {s}: {b[:200]!r}")
    return str(json.loads(b)["id"])


def _wait(api: str, token: str, sid: str) -> dict:
    deadline = time.time() + rg.POLL_TIMEOUT_S
    scan: dict = {}
    while time.time() < deadline:
        s, b, _ = rg._req("GET", f"{api}/v1/scans/{sid}", token=token)
        scan = json.loads(b)
        if scan.get("status") in ("succeeded", "failed", "cancelled", "completed"):
            break
        time.sleep(5)
    return scan


def compare(original: dict, engine: list[dict], upload: list[dict]) -> list[str]:
    """Differences between the two projects, as readable lines; empty when equal."""
    problems: list[str] = []
    originals = _walk(original.get("components") or [])
    new_stdlib = [
        c["purl"] for c in originals if str(c.get("purl", "")).startswith(NEW_STDLIB_PREFIX)
    ]
    targets = [c for c in originals if _is_target(c)]
    if not new_stdlib:
        problems.append(
            "precondition: the engine's SBOM names no pkg:github/golang/go component, "
            "so the comparison covers nothing"
        )
    if not targets:
        problems.append("precondition: the engine's SBOM has no bomlens:scan-target component")
    skipped = excluded_names(original)
    e_keys = {k for k in (_key(c, skipped) for c in engine) if k}
    u_keys = {k for k in (_key(c, skipped) for c in upload) if k}
    if not any(k.startswith(STDLIB_PREFIX) for k in u_keys):
        problems.append("upload: no pkg:golang/stdlib component stored")
    for k in sorted(k for k in u_keys if k.startswith(NEW_STDLIB_PREFIX)):
        problems.append(f"upload: stores the Go standard library as {k}")
    for t in targets:
        tk = _key(t, skipped)
        if tk and tk in u_keys:
            problems.append(f"upload: stores the scan target {tk} as a component")
    for k in sorted(e_keys - u_keys):
        problems.append(f"only in the engine scan: {k}")
    for k in sorted(u_keys - e_keys):
        problems.append(f"only in the upload: {k}")
    return problems


def _finding_keys(rows: list[dict]) -> set[tuple[str, str, str]]:
    return {
        (
            str(r.get("cve_id")),
            str(r.get("affected_component_name")),
            str(r.get("affected_component_version")),
        )
        for r in rows
    }


def compare_findings(
    engine_rows: list[dict], upload_rows: list[dict]
) -> tuple[list[str], dict[str, int]]:
    """The standard library's findings must be the same and not empty.

    Returns the failures and, for the summary, how the other findings differ
    (a difference there is reported, not failed).
    """
    problems: list[str] = []
    e_all, u_all = _finding_keys(engine_rows), _finding_keys(upload_rows)
    e_std = {k for k in e_all if k[1] == "stdlib"}
    u_std = {k for k in u_all if k[1] == "stdlib"}
    if not e_std:
        problems.append(
            "precondition: the engine scan has no finding on the Go standard library, "
            "so the comparison of findings covers nothing"
        )
    for k in sorted(e_std - u_std):
        problems.append("standard library finding only in the engine scan: " + "|".join(k))
    for k in sorted(u_std - e_std):
        problems.append("standard library finding only in the upload: " + "|".join(k))
    other = {
        "engine_findings": len(e_all - e_std),
        "upload_findings": len(u_all - u_std),
        "only_in_engine_scan": len((e_all - e_std) - (u_all - u_std)),
        "only_in_upload": len((u_all - u_std) - (e_all - e_std)),
    }
    return problems, other


def scan_engine_project(api: str, token: str, team: str, image: str) -> tuple[str, str, bytes]:
    """Scan ``image`` with the engine and return project id, scan id and the kept SBOM.

    A kept SBOM the copy loop missed costs one more scan.
    """
    last: Exception | None = None
    for attempt in range(1, ATTEMPTS + 1):
        pid = rg._create_project(api, token, team, "upload-compare")
        sid, status, scan, _ = rg._run_scan(
            api, token, pid, {"kind": "container", "metadata": {"image_ref": image}}
        )
        if status != "succeeded":
            raise RuntimeError(f"engine scan {status}: {scan.get('error_message')}")
        try:
            path, digest = artifact_row(sid)
            return pid, sid, read_original(path, digest)
        except NoCopy as exc:
            print(f"attempt {attempt}: {exc}")
            last = exc
    raise RuntimeError(f"the copy loop missed the kept SBOM {ATTEMPTS} times: {last}")


def run(api: str, image: str, out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    token = rg.login(api)
    team = rg._team(api, token)
    print(f"copy loop started in: {start_sniffers()}")
    pid, _sid, data = scan_engine_project(api, token, team, image)
    (out / "engine-original-bom.json").write_bytes(data)
    original = json.loads(data)
    engine = _components(api, token, pid)
    engine_rows = rg._vulnerability_rows(api, token, pid) or []

    pid2 = rg._create_project(api, token, team, "upload-compare-upload")
    sid2 = _ingest(api, token, pid2, data)
    scan2 = _wait(api, token, sid2)
    if scan2.get("status") not in ("succeeded", "completed"):
        print(f"FAIL upload scan {scan2.get('status')}: {scan2.get('error_message')}")
        return 1
    upload = _components(api, token, pid2)
    upload_rows = rg._vulnerability_rows(api, token, pid2) or []

    skipped = excluded_names(original)
    problems = compare(original, engine, upload)
    finding_problems, other_findings = compare_findings(engine_rows, upload_rows)
    problems += finding_problems
    record = scan2.get("metadata", {}).get("bomlens_format_compat")
    if record != {"scan_targets_removed": 1, "stdlib_renamed": 1}:
        problems.append(
            "upload: the scan records "
            f"{record} for bomlens_format_compat, expected one scan target and one standard "
            "library renamed"
        )
    summary = {
        "image": image,
        "engine_components": len(engine),
        "upload_components": len(upload),
        "format_compat_record": record,
        "not_compared": {
            "engine": sum(1 for c in engine if _key(c, skipped) is None),
            "upload": sum(1 for c in upload if _key(c, skipped) is None),
        },
        "findings": {"engine": len(engine_rows), "upload": len(upload_rows), **other_findings},
        "differences": problems,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    lines = [
        f"### Upload path comparison: {image}",
        "",
        f"engine scan {len(engine)} components, upload {len(upload)} components, "
        f"upload record {record}; file and operating-system components not compared: "
        f"engine {summary['not_compared']['engine']}, upload {summary['not_compared']['upload']}",
        f"findings: engine {len(engine_rows)}, upload {len(upload_rows)}; other than the "
        f"standard library, only in the engine scan {other_findings['only_in_engine_scan']}, "
        f"only in the upload {other_findings['only_in_upload']}",
        "",
    ]
    lines += [f"- {p}" for p in problems] or ["Same components."]
    step_summary = os.getenv("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a") as fh:
            fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if problems else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default=rg.DEFAULT_API)
    ap.add_argument("--image", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    return run(args.api, args.image, Path(args.out))


if __name__ == "__main__":
    sys.exit(main())
