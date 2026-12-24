# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Upload path comparison: the engine's scan and the upload of its own SBOM.

Scans one container image with the BomLens engine, takes the original SBOM
the engine wrote (kept as the scan's ``sbom_cyclonedx`` artifact on the
worker's workspace volume; ``GET /sbom`` regenerates a file from the stored
components, so it cannot stand in for it), uploads that file with
``sbom-ingest`` to a second project, and compares the stored components of
the two projects. With ``BOMLENS_FORMAT_COMPAT_ENABLED`` on they must be the
same: the Go standard library is ``pkg:golang/stdlib`` in both, no
``pkg:github/golang/go`` is stored, and the scan target is not a component.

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
import uuid
from pathlib import Path

import run_golden as rg

NEW_STDLIB_PREFIX = "pkg:github/golang/go@"
STDLIB_PREFIX = "pkg:golang/stdlib@"
SCAN_TARGET_MARK = "bomlens:scan-target"
# Containers that may hold the kept copy: the engine worker runs the task and
# shares the workspace volume with the in-process worker.
CANDIDATE_SERVICES = ("worker-engine", "celery-worker", "backend")


def _container(service: str) -> str | None:
    out = subprocess.run(
        ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.service={service}"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.split()
    return out[0] if len(out) == 1 else None


KEEP_DIR = "/tmp/golden-keep"
# Copies every kept SBOM it sees to KEEP_DIR, every 0.2 s for up to 40 minutes.
# The scan task removes its workspace when it ends, and a container scan's
# kept SBOM is gone by the time the API reports the scan, so the file has to be
# taken while the task is still running.
_SNIFFER = (
    f"mkdir -p {KEEP_DIR}; i=0; while [ $i -lt 12000 ]; do "
    "for f in /tmp/trustedoss/*/bomlens-verified/*_bom.json; do "
    f'[ -f "$f" ] && cp "$f" {KEEP_DIR}/$(basename "$f") 2>/dev/null; done; '
    "sleep 0.2; i=$((i+1)); done"
)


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


def read_original(path: str, digest: str) -> bytes:
    """The kept SBOM the copy loop took, checked against the artifact row's sha256."""
    name = Path(path).name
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
        elif digest and hashlib.sha256(out.stdout).hexdigest() != digest:
            problems.append(f"{service}: copy does not match sha256 {digest[:12]}")
        else:
            return out.stdout
    raise RuntimeError(f"cannot read the kept SBOM {name}: {'; '.join(problems)}")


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


def _key(component: dict) -> str | None:
    """The purl without qualifiers, or ``None`` for a component that has no purl.

    The engine path stores purls without qualifiers (``?arch=...&distro=...``)
    and does not store file or operating-system components; an upload keeps
    all of them. That difference is older than, and unrelated to, the format
    setting, so it is counted in the summary and not compared.
    """
    purl = component.get("purl")
    if isinstance(purl, str) and purl.startswith("pkg:"):
        return purl.split("?", 1)[0]
    return None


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
    import time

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
    e_keys = {k for k in map(_key, engine) if k}
    u_keys = {k for k in map(_key, upload) if k}
    if not any(k.startswith(STDLIB_PREFIX) for k in u_keys):
        problems.append("upload: no pkg:golang/stdlib component stored")
    for k in sorted(k for k in u_keys if k.startswith(NEW_STDLIB_PREFIX)):
        problems.append(f"upload: stores the Go standard library as {k}")
    for t in targets:
        for tk in (_key(t),):
            if tk and tk in u_keys:
                problems.append(f"upload: stores the scan target {tk} as a component")
    for k in sorted(e_keys - u_keys):
        problems.append(f"only in the engine scan: {k}")
    for k in sorted(u_keys - e_keys):
        problems.append(f"only in the upload: {k}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default=rg.DEFAULT_API)
    ap.add_argument("--image", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    token = rg.login(args.api)
    team = rg._team(args.api, token)
    name = "upload-compare"
    print(f"copy loop started in: {start_sniffers()}")
    pid = rg._create_project(args.api, token, team, name)
    sid, status, scan, _ = rg._run_scan(
        args.api, token, pid, {"kind": "container", "metadata": {"image_ref": args.image}}
    )
    if status != "succeeded":
        print(f"FAIL engine scan {status}: {scan.get('error_message')}")
        return 1
    engine = _components(args.api, token, pid)
    path, digest = artifact_row(sid)
    data = read_original(path, digest)
    (out / "engine-original-bom.json").write_bytes(data)
    original = json.loads(data)

    pid2 = rg._create_project(args.api, token, team, f"{name}-upload")
    sid2 = _ingest(args.api, token, pid2, data)
    scan2 = _wait(args.api, token, sid2)
    if scan2.get("status") not in ("succeeded", "completed"):
        print(f"FAIL upload scan {scan2.get('status')}: {scan2.get('error_message')}")
        return 1
    upload = _components(args.api, token, pid2)

    problems = compare(original, engine, upload)
    record = {
        "image": args.image,
        "engine_components": len(engine),
        "upload_components": len(upload),
        "format_compat_record": (scan2.get("metadata") or {}).get("bomlens_format_compat"),
        "not_compared": {
            "engine": sum(1 for c in engine if _key(c) is None),
            "upload": sum(1 for c in upload if _key(c) is None),
        },
        "differences": problems,
    }
    (out / "summary.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    summary = os.getenv("GITHUB_STEP_SUMMARY")
    lines = [
        f"### Upload path comparison: {args.image}",
        "",
        f"engine scan {len(engine)} components, upload {len(upload)} components, "
        f"upload record {record['format_compat_record']}; without a purl, not compared: "
        f"engine {record['not_compared']['engine']}, upload {record['not_compared']['upload']}",
        "",
    ]
    lines += [f"- {p}" for p in problems] or ["Same components."]
    if summary:
        with open(summary, "a") as fh:
            fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
