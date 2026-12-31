# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Run the engine's review actions on the kept files of a source match.

Each run is one container without a network. It reads copies of the files and
writes a result of its own, checked here as a scan's is.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from integrations.bomlens import engine
from integrations.bomlens.contract import (
    BomLensContractError,
    VerifiedOutput,
    load_manifest,
    read_output,
)

ROLE_CARRY: Final = "match-review.carry"
ROLE_REVIEWED: Final = "sbom.cyclonedx.reviewed"
#: ``apply`` found nothing the decisions are about, and wrote no SBOM.
_NO_MATCH: Final = "no_match"


@dataclass(frozen=True)
class ReviewFolders:
    #: Of this run alone, in the workspace.
    work: Path
    #: The kept files under the engine's names, with its manifest.
    inputs: Path


def _run(
    action: str, folders: ReviewFolders, role: str, **given: Any
) -> VerifiedOutput | None:
    folder = engine.run_review(
        action=action,
        run_id=uuid.uuid4(),
        work_dir=folders.work,
        inputs_dir=folders.inputs,
        **given,
    )
    manifest = load_manifest(folder)
    step = manifest.step(f"match-{action}")
    if step is not None and step.status == "skipped" and step.reason == _NO_MATCH:
        return None
    output = manifest.output(role)
    if step is None or step.status != "ok" or output is None:
        raise BomLensContractError(f"the engine did not finish the review action {action}")
    return read_output(folder, output)


def not_carried(
    folders: ReviewFolders, document: bytes, *, count: int, source_id: str
) -> dict[int, str]:
    """Which of the ``count`` decisions do not hold for the review, by their place
    in ``document``, and the engine's reason."""
    output = _run(
        "carry", folders, ROLE_CARRY, previous_decisions=document, carry_source_id=source_id
    )
    answer = output.document if output is not None else None
    entries, missed = (
        (answer.get("entries"), answer.get("notCarried")) if answer is not None else (None, None)
    )
    if not isinstance(entries, list) or not isinstance(missed, list):
        raise BomLensContractError("the engine did not say which decisions hold")
    found: dict[int, str] = {}
    for entry in missed:
        index = entry.get("index") if isinstance(entry, dict) else None
        if not isinstance(index, int) or not 0 <= index < count:
            raise BomLensContractError("the engine names a decision it was not given")
        found[index] = str(entry.get("reason"))
    # One about a file in several places is carried once for each.
    if len(entries) < count - len(found):
        raise BomLensContractError("the engine left out a decision without saying so")
    return found


def reviewed_sbom(folders: ReviewFolders, document: bytes) -> VerifiedOutput | None:
    """The SBOM with the decisions applied, or ``None`` when they change nothing."""
    return _run("apply", folders, ROLE_REVIEWED, decisions=document)


__all__ = ["ROLE_CARRY", "ROLE_REVIEWED", "ReviewFolders", "not_carried", "reviewed_sbom"]
