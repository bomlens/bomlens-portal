"""The vendored verification specs are never edited here.

``tests/verify-specs/PROVENANCE.md`` rule 1: they belong to the verification
team, and a local edit silently forks the oracle. ``specs.sha256`` records the
files as received, so an edit, an added file or a removed one fails here. It is
regenerated only when a new snapshot is brought over (see "Re-sync procedure").
"""

from __future__ import annotations

import hashlib
from pathlib import Path

VERIFY_SPECS = Path(__file__).resolve().parents[4] / "tests" / "verify-specs"


def test_vendored_specs_match_the_recorded_checksums() -> None:
    lines = (VERIFY_SPECS / "specs.sha256").read_text(encoding="utf-8").splitlines()
    recorded = {name: digest for digest, name in (line.split("  ", 1) for line in lines)}
    present = {
        f"specs/{path.name}": hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (VERIFY_SPECS / "specs").iterdir()
    }

    assert recorded, "specs.sha256 is empty"
    differing = sorted(
        name for name in recorded.keys() | present.keys() if recorded.get(name) != present.get(name)
    )
    assert not differing, (
        f"vendored specs differ from tests/verify-specs/specs.sha256: {differing}. "
        "Do not edit them (PROVENANCE.md rule 1): exclude the check in excluded.json instead."
    )
