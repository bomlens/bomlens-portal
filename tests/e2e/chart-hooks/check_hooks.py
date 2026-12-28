# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Read what `kubectl get jobs -w -o json` printed during one helm release.

Helm deletes a hook Job once it succeeded, so a release that went through says
nothing about which Jobs ran. The watch does: each named Job has to have
appeared and succeeded, no other may have run, and every container of each has
to be sealed and run as the expected user.

usage: check_hooks.py WATCH_FILE PREFIX UID JOB...
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def objects(stream: str) -> list[dict[str, Any]]:
    """The JSON documents of a watch, which are printed one after another."""
    decoder = json.JSONDecoder()
    found, at = [], 0
    while at < len(stream):
        if stream[at].isspace():
            at += 1
            continue
        try:
            document, at = decoder.raw_decode(stream, at)
        except json.JSONDecodeError:
            break  # The watch was stopped in the middle of a document.
        found.extend(document["items"] if document.get("kind") == "List" else [document])
    return found


def problems(jobs: list[dict[str, Any]], prefix: str, uid: int, expected: set[str]) -> list[str]:
    ran = {job["metadata"]["name"].removeprefix(prefix) for job in jobs}
    out = []
    if ran != expected:
        out.append(f"expected the Jobs {sorted(expected)}, saw {sorted(ran)}")
    for name in sorted(ran & expected):
        states = [job for job in jobs if job["metadata"]["name"] == prefix + name]
        if not any(job.get("status", {}).get("succeeded") for job in states):
            out.append(f"{name}: never seen succeeded")
        spec = states[-1]["spec"]["template"]["spec"]
        if spec.get("securityContext", {}).get("runAsUser") != uid:
            out.append(f"{name}: does not run as uid {uid}")
        for container in spec.get("initContainers", []) + spec["containers"]:
            context = container.get("securityContext", {})
            if not context.get("readOnlyRootFilesystem"):
                out.append(f"{name}/{container['name']}: the root filesystem is writable")
    return out


def main(argv: list[str]) -> int:
    watch, prefix, uid, *expected = argv
    found = problems(objects(Path(watch).read_text()), prefix, int(uid), set(expected))
    for line in found:
        print(f"::error::{line}")
    if not found:
        print(f"ran and succeeded as uid {uid}: {', '.join(sorted(expected))}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
