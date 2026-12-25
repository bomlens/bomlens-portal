# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One registry case on Kubernetes, inside the engine worker's pod.

``engine-kind.yml`` copies this and ``registry_case.py`` into the pod and calls
``check_kind.py <url> present|absent``: whether the library only the
repository's own POM names has to be in the SBOM. The settings files are the
mounted Secret's. Like ``tests/e2e/engine-kind/check_engine.py`` it calls the
adapter the scan tasks call, without the database. So which scans get the files
is not what this checks: ``check_compose.py`` does.
"""

from __future__ import annotations

import json
import re
import sys
import uuid
from pathlib import Path

import registry_case as case

from core.config import workspace_root
from integrations.bomlens import engine, registry_files
from integrations.bomlens.engine_util import BomLensEngineError


def mounted_password() -> str | None:
    text = (Path(registry_files.ENGINE_REGISTRY_DIR) / "settings.xml").read_text()
    found = re.search(r"<password>([^<]+)</password>", text)
    return found[1] if found else None


def scan(kind: str, url: str) -> tuple[set[str], str | None, Path, list[str], dict]:
    scan_id = uuid.uuid4()
    scan_dir = Path(workspace_root()) / scan_id.hex
    source = scan_dir / "source" / "repo"
    case.PROJECTS[kind](source, url)
    lines: list[str] = []
    records: list[engine.RunRecord] = []

    def sink(stage: str):
        return lambda _stream, line: lines.append(f"{stage} {line}")

    try:
        run = engine.run_source(
            scan_uuid=scan_id,
            scan_dir=scan_dir,
            source=source,
            project=f"registry-{kind}",
            version="1.0.0",
            fetch_license=False,
            deep_license=False,
            include_non_shipped=False,
            # The scan task decides this from the scan's row; there is none here.
            withhold_login=lambda: None,
            line_sink=sink,
            on_finish=records.append,
        )
    except BomLensEngineError as exc:
        print(f"{kind}: the engine failed: {exc}")
        return set(), "failed", scan_dir, lines, records[-1].metadata
    result = json.loads((run.output_dir / "bomlens-result.json").read_text())
    sbom = next(o for o in result["outputs"] if o["role"] == "sbom.cyclonedx")
    document = json.loads((run.output_dir / sbom["path"]).read_text())
    return case.internal_components(document), run.run_status, scan_dir, lines, run.metadata


def main() -> int:
    url, expected = sys.argv[1], sys.argv[2]
    assert expected in ("present", "absent")
    password = mounted_password()
    ok = True
    for kind in case.PROJECTS:
        found, status, scan_dir, lines, metadata = scan(kind, url)
        print(f"{kind}: {status}, internal components {sorted(found)}, metadata {metadata}")
        checks = {
            f"the transitive library is {expected}": (case.TRANSITIVE in found)
            == (expected == "present"),
            "the metadata names the roles": metadata["registry_files"]
            == ["gradle-properties", "maven-settings"],
            "no copy is left": not (scan_dir / registry_files.COPY_DIR_NAME).exists(),
        }
        if expected == "present":
            checks["the run succeeded"] = status in ("succeeded", "succeeded_degraded")
        else:
            checks["the run failed or is degraded"] = status in ("failed", "succeeded_degraded")
        if password:
            needles = case.forms("", password)
            text = "\n".join([*lines, json.dumps(metadata)]).encode()
            files = {
                str(p.relative_to(scan_dir)): p.read_bytes()
                for p in scan_dir.rglob("*")
                if p.is_file() and not p.is_symlink()
            }
            hits = list(case.find(text, needles, "log and metadata"))
            hits += [h for name, data in files.items() for h in case.find(data, needles, name)]
            checks[f"no password in the log and {len(files)} files {hits[:5]}"] = not hits
            checks["there was a log and a stage 1 log"] = bool(lines) and any(
                name.endswith("bomlens-stage1.log") for name in files
            )
        for what, passed in checks.items():
            print(("  ok    " if passed else "  FAIL  ") + what)
            ok = ok and passed
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
