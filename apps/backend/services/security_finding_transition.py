# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a person may do to the status of a security finding, as pure rules.

Stage 2a, unit 2a-09. The findings layer reuses the SCA status workflow
instead of keeping a second one (decision D2-2, plan revision 1 R11): the
transition matrix, the targets that need a Team Admin and the targets that
need a substantive justification are the ones in
:mod:`services.vulnerability_service`, imported, not copied. What this module
adds is only what is different on the findings layer:

* a ban list per gate (R11). On the findings layer an exception (unit 2a-11)
  replaces suppression: a person asks for an exception, which has a scope, a
  second person and an expiry date, instead of moving the finding to
  ``suppressed`` with none of those (N5). Every gate bans ``suppressed`` as a
  target today; the list is per gate so the SCA merge (stage 2b) can decide
  for its gate without touching the others. A finding already ``suppressed``
  may still leave it. A package finding's two-person request and its
  decision take the SCA vocabulary instead, as the Vulnerabilities PATCH
  does (``services.finding_approval_service._assert_move``, stage 2b-17).
* a secret's ``fixed`` needs the person to confirm the credential was revoked
  (D2-2). Removing a secret from the code does not make it safe; revoking it
  does.
* what a person's transition writes besides the status (:func:`resolution_after`),
  so the direct path, the bulk path and the approval path write the same
  columns.

The order of the checks is the order the callers answer in: an unknown
target, then the gate's ban, then the matrix (422 each), then the grade
(403). The grade is unreachable today because the only target that needs it
is banned on every gate; it is kept so lifting a ban cannot open that target
to every developer, and it is tested with the ban list emptied.

No database, no clock, no configuration.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import (
    AUTO_RESOLVABLE_STATUSES,
    FINDING_STATUS_VALUES,
    RESOLVED_STATUS,
)
from services.vulnerability_service import (
    STATUS_REQUIRES_JUSTIFICATION,
    STATUS_REQUIRES_TEAM_ADMIN,
    STATUS_TRANSITIONS,
)

SECRET_CHECK_TYPE = "secret_detection"  # noqa: S105 - a gate name

#: Shortest justification a VEX-significant target, or a secret's revocation
#: note, accepts. The SCA bar (M-1).
MIN_JUSTIFICATION_LEN = 10

#: Targets a person may not choose directly, per gate (R11, N5). Held equal
#: to the gate vocabulary by ``tests/unit/test_security_finding_transition.py``.
GATE_FORBIDDEN_TARGETS: dict[str, frozenset[str]] = {
    check_type: frozenset({"suppressed"}) for check_type in CHECK_TYPE_VALUES
}

#: Longest revocation note the column holds.
REVOCATION_NOTE_MAX = 2000


class TransitionRefused(Exception):
    """Base class. ``code`` is the stable token a client reads."""

    code: str = "invalid_transition"

    def __init__(self, message: str, *, allowed_to: list[str] | None = None) -> None:
        super().__init__(message)
        self.allowed_to: list[str] = list(allowed_to or [])


class TransitionInvalid(TransitionRefused):
    """The matrix or the gate's ban list does not allow the move (422)."""


class TransitionGradeTooLow(TransitionRefused):
    """The move needs a Team Admin (403)."""

    code = "forbidden"


class JustificationTooThin(TransitionRefused):
    """A VEX-significant target without a substantive reason (422)."""

    code = "justification_required"


class RevocationNotConfirmed(TransitionRefused):
    """A secret's ``fixed`` without the revocation confirmation (422)."""

    code = "revocation_required"


def is_secret(check_type: str, secret_category: bool) -> bool:
    """A secret detection finding, or a secret found by another gate."""
    return check_type == SECRET_CHECK_TYPE or bool(secret_category)


def allowed_targets(check_type: str, current: str) -> list[str]:
    """Where a person may move a finding of this gate from ``current``."""
    banned = GATE_FORBIDDEN_TARGETS.get(check_type, frozenset())
    return sorted(STATUS_TRANSITIONS.get(current, frozenset()) - banned)


def assert_transition(*, check_type: str, current: str, target: str, is_group_admin: bool) -> None:
    """Raise unless a person of this grade may move ``current`` to ``target``.

    ``current == target`` is not a move; callers treat it as a no-op first.
    """
    if target not in FINDING_STATUS_VALUES:
        raise TransitionInvalid(
            f"unknown target status: {target!r}",
            allowed_to=allowed_targets(check_type, current),
        )
    if target in GATE_FORBIDDEN_TARGETS.get(check_type, frozenset()):
        raise TransitionInvalid(
            f"a {check_type} finding cannot be moved to {target!r}; "
            "ask for an exception instead",
            allowed_to=allowed_targets(check_type, current),
        )
    if target not in STATUS_TRANSITIONS.get(current, frozenset()):
        raise TransitionInvalid(
            f"cannot transition {current!r} to {target!r}",
            allowed_to=allowed_targets(check_type, current),
        )
    if target in STATUS_REQUIRES_TEAM_ADMIN and not is_group_admin:
        raise TransitionGradeTooLow(
            f"transitioning a finding to {target!r} requires role >= group_admin"
        )


def assert_reason(
    *,
    target: str,
    justification: str | None,
    secret: bool,
    revocation_confirmed: bool,
) -> None:
    """The reasons a target needs: a justification, a secret's revocation."""
    reason = (justification or "").strip()
    if target in STATUS_REQUIRES_JUSTIFICATION and len(reason) < MIN_JUSTIFICATION_LEN:
        raise JustificationTooThin(
            f"transition to {target!r} requires a justification of at least "
            f"{MIN_JUSTIFICATION_LEN} characters"
        )
    if secret and target == RESOLVED_STATUS:
        if not revocation_confirmed:
            raise RevocationNotConfirmed(
                "a secret is fixed once the credential is revoked; confirm the "
                "revocation (revocation_confirmed) to record it"
            )
        if len(reason) < MIN_JUSTIFICATION_LEN:
            raise RevocationNotConfirmed(
                "say how the credential was revoked in the justification "
                f"(at least {MIN_JUSTIFICATION_LEN} characters)"
            )


@dataclass(frozen=True)
class Resolution:
    """The columns a person's transition writes besides the status."""

    resolved_at: datetime | None
    resolution_context: str | None
    revocation_confirmed_at: datetime | None
    revocation_confirmed_by_user_id: object | None
    revocation_note: str | None


def resolution_after(
    *,
    target: str,
    secret: bool,
    now: datetime,
    confirmed_by: object | None,
    confirmed_at: datetime | None,
    note: str | None,
    resolved_at: datetime | None,
    resolution_context: str | None,
) -> Resolution:
    """What the resolution and revocation columns become.

    * ``fixed``: resolved now, by a person, so no resolution context (the
      contexts name why the resolution model resolved something). A secret
      records who confirmed the revocation, when and how.
    * An open status (``new``, ``analyzing``, ``exploitable``): the finding is
      open again, so the resolution is cleared. A recurrence after a person's
      ``fixed`` is the ingest's, which also clears it (R10).
    * A status a person closed (``not_affected``, ``false_positive``,
      ``suppressed``): reachable only from an open status, whose resolution is
      already empty; kept as it is.

    The revocation columns belong to one ``fixed``: leaving it clears them, so
    a later ``fixed`` asks for a new confirmation. The audit row keeps the old.
    """
    if target == RESOLVED_STATUS:
        return Resolution(
            resolved_at=now,
            resolution_context=None,
            revocation_confirmed_at=(confirmed_at or now) if secret else None,
            revocation_confirmed_by_user_id=confirmed_by if secret else None,
            revocation_note=(note or "").strip()[:REVOCATION_NOTE_MAX] if secret else None,
        )
    if target in AUTO_RESOLVABLE_STATUSES:
        return Resolution(None, None, None, None, None)
    return Resolution(resolved_at, resolution_context, None, None, None)


__all__ = [
    "GATE_FORBIDDEN_TARGETS",
    "MIN_JUSTIFICATION_LEN",
    "REVOCATION_NOTE_MAX",
    "SECRET_CHECK_TYPE",
    "JustificationTooThin",
    "Resolution",
    "RevocationNotConfirmed",
    "TransitionGradeTooLow",
    "TransitionInvalid",
    "TransitionRefused",
    "allowed_targets",
    "assert_reason",
    "assert_transition",
    "is_secret",
    "resolution_after",
]
