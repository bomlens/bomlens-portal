# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A library the engine calls ``auto`` and did not add is one to decide about."""

from __future__ import annotations

import json
from pathlib import Path

from integrations.bomlens.contract import ROLE_SBOM_CYCLONEDX, load_manifest, read_output
from tasks.source_match_result import (
    REASON_NOT_IN_SBOM,
    declared_names,
    read_matched,
    split_matched,
)

RUN = Path(__file__).parents[1] / "fixtures" / "bomlens-match-onefile"


def test_a_single_file_match_is_not_shown_as_added() -> None:
    result = load_manifest(RUN)
    output = result.output(ROLE_SBOM_CYCLONEDX)
    assert output is not None
    sbom = read_output(RUN, output).document
    rest, libraries = split_matched(sbom)

    matched = read_matched(result, RUN, libraries, rest, declared_names(rest))

    items = {item.name: item for item in matched.review.items}
    assert "handlebars" not in {c.get("name") for c in sbom["components"]}
    assert (items["handlebars"].tier, items["handlebars"].reasons) == (
        "decide",
        (REASON_NOT_IN_SBOM,),
    )
    # Those the SBOM has, by the match or by the lock file, stay as the engine said.
    assert {items[name].tier for name in ("keeper", "lodash", "minimist")} == {"auto"}
    # As many as the engine said, and the one more.
    queue = json.loads(next(RUN.glob("*_vendored_review.json")).read_text(encoding="utf-8"))
    said = sum(item["tier"] == "decide" for item in queue["items"])
    assert matched.review_count == said + 1
