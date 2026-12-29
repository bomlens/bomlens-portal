# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One job: start the build tools and say what happened.

A child of :mod:`.server`, started once per job and killed with everything it
started. Reads the job from standard input and writes one JSON object per line
to standard output. The scanned project's code runs under this process, so the
server and the scan worker trust none of it.
"""

from __future__ import annotations

import json
import signal
import sys
import threading
import uuid
from pathlib import Path
from typing import Any

from integrations import cdxgen
from integrations.build_prep import new_repository, prepare_for_cdxgen
from integrations.build_worker.protocol import MAX_LINE_CHARS, MAX_MESSAGE_CHARS
from integrations.govulncheck import run_govulncheck
from integrations.scan_executor.base import SbomGenRequest
from integrations.scan_executor.docker_guard import refuse_build_with_docker_access
from integrations.scan_executor.inprocess import InProcessExecutor

#: What cdxgen's failures are called on the way back (see ``client._ERRORS``).
_ERROR_KINDS = (
    (cdxgen.CdxgenNotInstalled, "not_installed"),
    (cdxgen.CdxgenTimeout, "timeout"),
)

_out = sys.stdout.buffer
_lock = threading.Lock()


def _say(event: str, **values: Any) -> None:
    line = json.dumps({"event": event, **values}).encode("utf-8") + b"\n"
    with _lock:
        _out.write(line)
        _out.flush()


def _sbom(job: dict[str, Any]) -> None:
    source = Path(job["source_dir"])
    project = Path(job["project_root"])
    scan = uuid.UUID(job["scan_id"])
    if job["repository"]:
        new_repository(project)
    request = SbomGenRequest(
        scan_uuid=scan,
        source_dir=source,
        output_dir=Path(job["output_dir"]),
        detected_env=job["detected_env"],
        spec_version=job["spec_version"],
        fetch_license=job["fetch_license"],
        verbose=job["verbose"],
        timeout_seconds=job["timeout_seconds"],
        project_root=project,
    )
    InProcessExecutor().generate_sbom(
        request,
        prep=lambda: prepare_for_cdxgen(
            source_dir=project,
            scan_uuid=scan,
            on_outcome=lambda reason: _say("outcome", stage="prep", reason=reason),
        ),
        stage=lambda stage: _say("stage", stage=stage),
        line_callback=lambda stream, line: _say(
            "line", stream=stream, line=line[:MAX_LINE_CHARS]
        ),
    )


def _govulncheck(job: dict[str, Any]) -> None:
    refuse_build_with_docker_access("govulncheck")
    result = run_govulncheck(module_dir=Path(job["project_root"]))
    _say(
        "verdicts",
        analysed=result.analysed,
        verdicts=result.verdicts,
        reason=result.reason,
        left_out=sorted(result.left_out),
    )


def main() -> int:
    job = json.load(sys.stdin)
    # The server blocks these; the tools end by them.
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM, signal.SIGINT})
    # Anything else that prints must not break the event lines.
    sys.stdout = sys.stderr
    try:
        (_sbom if job["kind"] == "sbom" else _govulncheck)(job)
    except Exception as exc:  # noqa: BLE001 - reported; the server decides nothing on it
        kind = next((name for cls, name in _ERROR_KINDS if isinstance(exc, cls)), "failed")
        _say("error", kind=kind, message=str(exc)[:MAX_MESSAGE_CHARS])
        return 1
    _say("done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
