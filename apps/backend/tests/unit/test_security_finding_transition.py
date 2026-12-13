# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The transition rules of security findings (unit 2a-09), as pure functions.

The findings layer has no matrix of its own: it reads the SCA one. These pin
that it still does (rule 2: the vocabularies are held equal, not copied), that
the ban list covers exactly the gates, and every cell of the rules.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import get_args

import pytest

from models.scan import VULN_FINDING_STATUS_VALUES
from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import (
    AUTO_RESOLVABLE_STATUSES,
    FINDING_STATUS_VALUES,
    HUMAN_CLOSED_STATUSES,
)
from schemas.security_finding_read import FindingStatus
from services import security_finding_transition as rules
from services.vulnerability_service import (
    STATUS_REQUIRES_JUSTIFICATION,
    STATUS_REQUIRES_TEAM_ADMIN,
    STATUS_TRANSITIONS,
)

NOW = datetime(2026, 12, 13, tzinfo=UTC)
REASON = "a reason of enough length"


def test_the_matrix_is_the_sca_one_over_the_stored_vocabulary() -> None:
    assert set(STATUS_TRANSITIONS) == set(FINDING_STATUS_VALUES) == set(VULN_FINDING_STATUS_VALUES)
    targets = set().union(*STATUS_TRANSITIONS.values())
    assert targets <= set(FINDING_STATUS_VALUES)
    assert set(get_args(FindingStatus)) == set(FINDING_STATUS_VALUES)
    # The module reads the SCA objects; it does not keep copies.
    for name, sca in (
        ("STATUS_TRANSITIONS", STATUS_TRANSITIONS),
        ("STATUS_REQUIRES_TEAM_ADMIN", STATUS_REQUIRES_TEAM_ADMIN),
        ("STATUS_REQUIRES_JUSTIFICATION", STATUS_REQUIRES_JUSTIFICATION),
    ):
        assert getattr(rules, name) is sca, name


def test_the_ban_list_names_every_gate_and_only_stored_statuses() -> None:
    assert set(rules.GATE_FORBIDDEN_TARGETS) == set(CHECK_TYPE_VALUES)
    for banned in rules.GATE_FORBIDDEN_TARGETS.values():
        assert banned <= set(FINDING_STATUS_VALUES)
        # N5: an exception replaces suppression on the findings layer.
        assert "suppressed" in banned


@pytest.mark.parametrize("gate", CHECK_TYPE_VALUES)
@pytest.mark.parametrize("current", FINDING_STATUS_VALUES)
@pytest.mark.parametrize("target", FINDING_STATUS_VALUES)
def test_every_cell(gate: str, current: str, target: str) -> None:
    if current == target:
        pytest.skip("not a move")
    banned = rules.GATE_FORBIDDEN_TARGETS[gate]
    allowed = STATUS_TRANSITIONS[current] - banned
    assert rules.allowed_targets(gate, current) == sorted(allowed)
    if target in allowed:
        rules.assert_transition(
            check_type=gate, current=current, target=target, is_group_admin=True
        )
        return
    with pytest.raises(rules.TransitionInvalid) as caught:
        rules.assert_transition(
            check_type=gate, current=current, target=target, is_group_admin=True
        )
    assert caught.value.allowed_to == sorted(allowed)


def test_an_unknown_target_is_invalid() -> None:
    with pytest.raises(rules.TransitionInvalid):
        rules.assert_transition(
            check_type="sast", current="new", target="closed", is_group_admin=True
        )


def test_the_grade_is_checked_when_a_ban_is_lifted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(rules.GATE_FORBIDDEN_TARGETS, "sast", frozenset())
    with pytest.raises(rules.TransitionGradeTooLow):
        rules.assert_transition(
            check_type="sast", current="new", target="suppressed", is_group_admin=False
        )
    rules.assert_transition(
        check_type="sast", current="new", target="suppressed", is_group_admin=True
    )


def test_the_ban_comes_before_the_grade() -> None:
    with pytest.raises(rules.TransitionInvalid):
        rules.assert_transition(
            check_type="sast", current="new", target="suppressed", is_group_admin=False
        )


@pytest.mark.parametrize("target", sorted(STATUS_REQUIRES_JUSTIFICATION))
def test_a_vex_target_needs_ten_characters(target: str) -> None:
    with pytest.raises(rules.JustificationTooThin):
        rules.assert_reason(
            target=target,
            justification=" " * 20 + "short",
            secret=False,
            revocation_confirmed=False,
        )
    rules.assert_reason(
        target=target, justification=REASON, secret=False, revocation_confirmed=False
    )


@pytest.mark.parametrize(
    ("confirmed", "justification", "refused"),
    [(False, REASON, True), (True, None, True), (True, "short", True), (True, REASON, False)],
)
def test_a_secrets_fix_needs_the_confirmation_and_how(
    confirmed: bool, justification: str | None, refused: bool
) -> None:
    def call() -> None:
        rules.assert_reason(
            target="fixed",
            justification=justification,
            secret=True,
            revocation_confirmed=confirmed,
        )

    if refused:
        with pytest.raises(rules.RevocationNotConfirmed):
            call()
    else:
        call()
    # Not a secret: nothing asked.
    rules.assert_reason(
        target="fixed", justification=None, secret=False, revocation_confirmed=False
    )


def test_a_secret_is_the_gate_or_the_category() -> None:
    assert rules.is_secret("secret_detection", False)
    assert rules.is_secret("container", True)
    assert not rules.is_secret("sast", False)


def test_fixed_resolves_now_and_records_the_revocation_of_a_secret_only() -> None:
    who = uuid.uuid4()
    secret = rules.resolution_after(
        target="fixed",
        secret=True,
        now=NOW,
        confirmed_by=who,
        confirmed_at=None,
        note=f"  {REASON}  ",
        resolved_at=None,
        resolution_context=None,
    )
    plain = rules.resolution_after(
        target="fixed",
        secret=False,
        now=NOW,
        confirmed_by=who,
        confirmed_at=None,
        note=REASON,
        resolved_at=None,
        resolution_context=None,
    )
    assert secret == rules.Resolution(NOW, None, NOW, who, REASON)
    assert plain == rules.Resolution(NOW, None, None, None, None)


@pytest.mark.parametrize("target", AUTO_RESOLVABLE_STATUSES)
def test_an_open_status_clears_the_resolution(target: str) -> None:
    after = rules.resolution_after(
        target=target,
        secret=True,
        now=NOW,
        confirmed_by=uuid.uuid4(),
        confirmed_at=NOW,
        note=REASON,
        resolved_at=NOW,
        resolution_context="general",
    )
    assert after == rules.Resolution(None, None, None, None, None)


@pytest.mark.parametrize("target", HUMAN_CLOSED_STATUSES)
def test_a_closed_status_keeps_the_resolution(target: str) -> None:
    after = rules.resolution_after(
        target=target,
        secret=False,
        now=NOW,
        confirmed_by=None,
        confirmed_at=None,
        note=None,
        resolved_at=NOW,
        resolution_context="general",
    )
    assert after == rules.Resolution(NOW, "general", None, None, None)


def test_a_long_note_is_cut_to_the_column() -> None:
    after = rules.resolution_after(
        target="fixed",
        secret=True,
        now=NOW,
        confirmed_by=None,
        confirmed_at=NOW,
        note="x" * 5000,
        resolved_at=None,
        resolution_context=None,
    )
    assert after.revocation_note is not None
    assert len(after.revocation_note) == rules.REVOCATION_NOTE_MAX
