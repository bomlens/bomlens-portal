# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The screens have a text, in both languages, for every code a review answers with."""

from __future__ import annotations

import ast
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any, get_args

import pytest

from models import source_match as model
from schemas.source_match_review import (
    AcceptedDecision,
    BundleState,
    ItemState,
    UnusedBecause,
)
from services import source_match_confirm, source_match_premises
from services.source_match_effect import COMPONENT_APPROVAL, RULES
from services.source_match_preview import FAILURE_REASONS, INPUT_TOO_LARGE
from tasks import source_match_apply

BACKEND = Path(__file__).resolve().parents[2]
SERVICES = ("access", "decisions", "preview", "confirm", "requests", "queue")
#: The values a 422 names, and the two answers that are told by their status.
FIELDS = {"reason", "declared_as", "version", "choice", "justification"}
BY_STATUS = {"failed", "stale", "forbidden"}


def _words(language: str) -> dict[str, Any]:
    path = BACKEND.parent / f"frontend/src/locales/{language}/source_match.json"
    review: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))["review"]
    return review


def _refusals() -> set[str]:
    """The reasons written where a refusal is raised, and the ones kept in a name."""
    named = {
        *(f"review_{problem}" for problem in model.REVIEW_PROBLEMS),
        *(f"item_{blocked}" for blocked in model.ITEM_BLOCKS),
        *(reason for reason, _ in source_match_confirm._NOT_READY.values()),
        source_match_confirm._CLOSED[0],
        source_match_confirm.PREVIEW_CHANGED,
        source_match_confirm.REQUEST_OPEN,
        "change_requests_disabled",
        "too_many_decisions",
        INPUT_TOO_LARGE,
    }
    written = set()
    for name in SERVICES:
        source = (BACKEND / f"services/source_match_{name}.py").read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "SourceMatchConflict"
                and node.args
                and isinstance(node.args[0], ast.Constant)
            ):
                written.add(str(node.args[0].value))
    assert len(written) > 8
    return named | written


CODES: dict[str, Iterable[str]] = {
    "state": get_args(ItemState),
    "problem": model.REVIEW_PROBLEMS,
    "outcome": set(model.REVIEW_OUTCOMES) - {model.OUTCOME_NONE},
    "kind": model.ITEM_KINDS,
    "blocked": model.ITEM_BLOCKS,
    "decision": get_args(AcceptedDecision),
    "recheck": {
        source_match_premises.GONE,
        source_match_premises.SCOPE,
        source_match_premises.BLOCKED,
        source_match_premises.FILES,
        source_match_premises.CANDIDATES,
        source_match_premises.CONTESTS,
        source_match_premises.DECLARED,
        source_match_premises.DEPENDS,
        # The heading, and what the engine refused.
        "title",
        "other",
    },
    "failure": {
        *FAILURE_REASONS,
        source_match_apply.NO_TIME_LEFT,
        source_match_apply.TOO_LARGE,
        source_match_apply.CHANGED,
        source_match_apply.NOT_ALLOWED,
        source_match_apply.NEEDS_APPROVAL,
        source_match_apply.NEW_ADDRESS,
    },
    "rule": {*RULES, f"{COMPONENT_APPROVAL}_decided"},
    "errors": _refusals() | FIELDS | BY_STATUS,
}


@pytest.mark.parametrize("language", ["en", "ko"])
@pytest.mark.parametrize("group", CODES)
def test_every_code_has_a_text_and_no_text_is_left_over(language: str, group: str) -> None:
    assert set(_words(language)[group]) == set(CODES[group])


@pytest.mark.parametrize("language", ["en", "ko"])
def test_every_reason_a_decision_is_not_used_has_a_text(language: str) -> None:
    assert set(_words(language)["in_force"]["unused_because"]) == set(get_args(UnusedBecause))


@pytest.mark.parametrize("language", ["en", "ko"])
def test_a_scan_is_not_said_to_be_asked_for_again(language: str) -> None:
    """A preview is asked for again and a scan is run again, so what both can end with has
    a text for each."""
    words = _words(language)
    again = {"en": "Ask for it again", "ko": "다시 요청하"}[language]
    of_preview = {code for code, text in words["failure"].items() if again in text}
    # Only a preview waits to be started.
    assert set(words["scan_failure"]) == of_preview - {"not_started"}
    assert not any(again in text for text in words["scan_failure"].values())


@pytest.mark.parametrize("language", ["en", "ko"])
def test_every_state_of_a_preview_has_a_text(language: str) -> None:
    assert set(_words(language)["bundles"]["state"]) == set(model.BUNDLE_STATES)
    assert set(get_args(BundleState)) == set(model.BUNDLE_STATES)
    assert set(get_args(AcceptedDecision)) == set(model.SOURCE_MATCH_DECISIONS)


@pytest.mark.parametrize("language", ["en", "ko"])
def test_every_state_that_ends_a_preview_is_explained(language: str) -> None:
    ended = {
        model.BUNDLE_SUPERSEDED,
        *source_match_confirm._ENDS_AS.values(),
    }
    assert ended == {"superseded", "rejected", "cancelled", "expired"}
    assert ended <= set(_words(language)["bundle"])


@pytest.mark.parametrize("language", ["en", "ko"])
def test_the_guide_names_the_states_and_decisions_as_the_screen_does(language: str) -> None:
    place = "docs" if language == "en" else "i18n/ko/docusaurus-plugin-content-docs/current"
    guide = BACKEND.parents[1] / "docs-site" / place / "user-guide/components-and-licenses.md"
    text = guide.read_text(encoding="utf-8")
    words = _words(language)
    for name in (*words["state"].values(), *words["decision"].values()):
        assert f"| **{name}** |" in text, name


@pytest.mark.parametrize("language", ["en", "ko"])
def test_the_texts_name_the_limit_of_a_preview(language: str) -> None:
    from services.source_match_preview import MAX_INPUT_BYTES

    words = _words(language)
    for said in (words["failure"][INPUT_TOO_LARGE], words["errors"][INPUT_TOO_LARGE]):
        assert f"{MAX_INPUT_BYTES // (1024 * 1024)} MiB" in said
