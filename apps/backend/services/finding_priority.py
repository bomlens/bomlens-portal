# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Finding priority, models p1 and p2 (stage 3, units 3-02 and 3-14,
decisions D3-2, D3-4 and D3-11).

One bundle of inputs in, one :class:`PriorityResult` out: a tier (``urgent``,
``high``, ``medium``, ``low``), a key that orders findings inside a tier, the
reason codes that explain both, and the model version. The module reads no
database, no clock and no environment, so the same inputs always give the
same result and a caller can recompute a priority wherever an input changes.

The rules are data, :data:`models.security_finding_vocab.PRIORITY_RULES`
(model p1) and :data:`~models.security_finding_vocab.PRIORITY_RULES_P2`
(model p2, p1 plus ``deployed_production``). The caller names the model;
p1 is the default, so a caller that does not know about deployment records
computes exactly what it computed before. This module only says when each
rule's condition holds (:data:`_CONDITIONS`) and applies the effects in one
order:

1. the base tier from the severity
   (:data:`~models.security_finding_vocab.PRIORITY_BASE_TIER_BY_SEVERITY`);
2. one tier up per raise group with a rule that holds;
3. one tier down when an analyser proved the finding unreachable;
4. the floors (``kev``, ``secret``), which win over the lowering.

An unknown input never lowers the tier. An unknown exposure or environment
raises like an internet-facing production service (revision 1 of the stage 3
plan), and each unknown input of the finding's gate adds its own reason code,
so a reader sees what the tier did not know.

What a caller must not do with the result: use the tier as a build gate
condition (revision 1, D4-2). A tier changes when the model or an input such
as EPSS changes, and a scan-pinned gate verdict must not. The gate path guard
in ``tests/unit/test_judgment_read_sites.py`` keeps the gate modules from
importing this module. A finding row stores the tier computed without a
service (exposure and environment ``unknown``); a tier for one service is
computed when it is read (revision 1).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import (
    PRIORITY_BASE_TIER_BY_SEVERITY,
    PRIORITY_EFFECT_FLOOR,
    PRIORITY_EFFECT_LOWER,
    PRIORITY_EFFECT_RAISE,
    PRIORITY_ENVIRONMENT_VALUES,
    PRIORITY_EPSS_PERCENTILE_THRESHOLD,
    PRIORITY_EXPOSURE_VALUES,
    PRIORITY_MODEL_VERSION,
    PRIORITY_RULES_BY_MODEL,
    PRIORITY_SEVERITY_ORDER,
    PRIORITY_TIER_VALUES,
    PRIORITY_VULNERABILITY_CHECK_TYPES,
)

#: EPSS scores are kept to this many steps per unit in the sort key, so the
#: key is all integers and compares the same in Python and in a database.
_EPSS_SCALE = 1_000_000

#: In-tier EPSS groups (the third part of the sort key). A finding with no
#: EPSS is its own group between the scores at or above the threshold and the
#: ones below it (revision 1, D3-4), not the bottom of the tier.
EPSS_GROUP_AT_OR_ABOVE_THRESHOLD = 0
EPSS_GROUP_MISSING = 1
EPSS_GROUP_BELOW_THRESHOLD = 2


@dataclass(frozen=True)
class PriorityInputs:
    """Everything the model reads about one finding.

    ``epss_score`` and ``epss_percentile`` come together from one EPSS record
    or are both None. ``kev``, ``reachable`` and ``fix_available`` are None
    when nobody knows. ``secret`` is True for a leaked credential found by any
    gate; a finding of the ``secret_detection`` gate is a secret either way.
    """

    check_type: str
    severity: str
    epss_score: float | None = None
    epss_percentile: float | None = None
    kev: bool | None = None
    secret: bool = False
    reachable: bool | None = None
    fix_available: bool | None = None
    exposure: str = "unknown"
    environment: str = "unknown"
    #: The finding is in the scan a deployment record reports as running in
    #: production now (unit 3-14). Read by model p2 only; False when nobody
    #: reported it, which never lowers anything.
    deployed_production: bool = False

    def __post_init__(self) -> None:
        if self.check_type not in CHECK_TYPE_VALUES:
            raise ValueError(f"unknown check type {self.check_type!r}")
        if self.severity not in PRIORITY_SEVERITY_ORDER:
            raise ValueError(f"unknown severity {self.severity!r}")
        if self.exposure not in PRIORITY_EXPOSURE_VALUES:
            raise ValueError(f"unknown exposure {self.exposure!r}")
        if self.environment not in PRIORITY_ENVIRONMENT_VALUES:
            raise ValueError(f"unknown environment {self.environment!r}")
        if (self.epss_score is None) != (self.epss_percentile is None):
            raise ValueError("EPSS score and percentile come together or not at all")
        for name in ("epss_score", "epss_percentile"):
            value = getattr(self, name)
            if value is not None and not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be between 0 and 1, got {value!r}")

    @property
    def is_secret(self) -> bool:
        return self.secret or self.check_type == "secret_detection"

    @property
    def names_a_vulnerability(self) -> bool:
        return self.check_type in PRIORITY_VULNERABILITY_CHECK_TYPES


@dataclass(frozen=True)
class PriorityResult:
    tier: str
    #: Orders findings inside one tier, ascending: KEV first, then severity
    #: (:data:`~models.security_finding_vocab.PRIORITY_SEVERITY_ORDER`), then
    #: the EPSS group, then the EPSS score, highest first. A list adds its own
    #: last tie-breaks (first seen, id).
    sort_key: tuple[int, int, int, int]
    reasons: tuple[str, ...]
    model: str

    @property
    def order_key(self) -> tuple[int, int, int, int, int]:
        """Orders findings across tiers: the tier first, then :attr:`sort_key`."""
        return (PRIORITY_TIER_VALUES.index(self.tier), *self.sort_key)


def _epss_high(i: PriorityInputs) -> bool:
    return i.epss_percentile is not None and i.epss_percentile >= PRIORITY_EPSS_PERCENTILE_THRESHOLD


#: When each reason code applies. The keys are exactly the rule table's codes
#: (contract test); the effects live in the table, not here.
_CONDITIONS: dict[str, Callable[[PriorityInputs], bool]] = {
    "kev": lambda i: i.kev is True,
    "secret": lambda i: i.is_secret,
    "epss_high": _epss_high,
    "reachable": lambda i: i.reachable is True,
    "internet_exposed": lambda i: i.exposure == "internet",
    "exposure_unknown": lambda i: i.exposure == "unknown",
    "production": lambda i: i.environment == "production",
    "environment_unknown": lambda i: i.environment == "unknown",
    "unreachable": lambda i: i.reachable is False,
    "severity_unknown": lambda i: i.severity == "unknown",
    "kev_unknown": lambda i: i.names_a_vulnerability and i.kev is None,
    "epss_unknown": lambda i: i.names_a_vulnerability and i.epss_percentile is None,
    "reachability_unknown": lambda i: i.names_a_vulnerability and i.reachable is None,
    "fix_available": lambda i: i.fix_available is True,
    "fix_unknown": lambda i: i.names_a_vulnerability and i.fix_available is None,
    "deployed_production": lambda i: i.deployed_production,
}


def _epss_group(i: PriorityInputs) -> int:
    if i.epss_percentile is None:
        return EPSS_GROUP_MISSING
    if _epss_high(i):
        return EPSS_GROUP_AT_OR_ABOVE_THRESHOLD
    return EPSS_GROUP_BELOW_THRESHOLD


def _sort_key(i: PriorityInputs) -> tuple[int, int, int, int]:
    score = 0 if i.epss_score is None else -round(i.epss_score * _EPSS_SCALE)
    return (
        0 if i.kev is True else 1,
        PRIORITY_SEVERITY_ORDER.index(i.severity),
        _epss_group(i),
        score,
    )


def compute_priority(
    inputs: PriorityInputs, *, model: str = PRIORITY_MODEL_VERSION
) -> PriorityResult:
    """The tier, in-tier sort key and reason codes of one finding under
    *model* (``p1`` unless the caller names another)."""
    try:
        rules = PRIORITY_RULES_BY_MODEL[model]
    except KeyError:
        raise ValueError(f"unknown priority model {model!r}") from None
    reasons = tuple(code for code, _effect, _arg in rules if _CONDITIONS[code](inputs))
    # Positions in PRIORITY_TIER_VALUES: 0 is the most urgent.
    lowest = len(PRIORITY_TIER_VALUES) - 1
    position = PRIORITY_TIER_VALUES.index(PRIORITY_BASE_TIER_BY_SEVERITY[inputs.severity])
    raised_groups: set[str | None] = set()
    lowered = False
    floors: list[int] = []
    for code, effect, argument in rules:
        if code not in reasons:
            continue
        if effect == PRIORITY_EFFECT_RAISE:
            raised_groups.add(argument)
        elif effect == PRIORITY_EFFECT_LOWER:
            lowered = True
        elif effect == PRIORITY_EFFECT_FLOOR and argument is not None:
            floors.append(PRIORITY_TIER_VALUES.index(argument))
    position -= len(raised_groups)
    if lowered:
        position += 1
    position = min(max(position, 0), lowest)
    for floor in floors:
        position = min(position, floor)
    return PriorityResult(
        tier=PRIORITY_TIER_VALUES[position],
        sort_key=_sort_key(inputs),
        reasons=reasons,
        model=model,
    )


#: The service attributes the model reads, with the values each may take.
SERVICE_CONTEXT_VALUES: dict[str, tuple[str, ...]] = {
    "exposure": PRIORITY_EXPOSURE_VALUES,
    "environment": PRIORITY_ENVIRONMENT_VALUES,
}


def service_change_lowers_priority(attribute: str, old: str, new: str) -> bool:
    """Whether changing one service attribute from *old* to *new* lowers a tier.

    The definition of "lowering" for the history of a service (D3-9): the
    change lowers priority when there is a finding, of any gate and severity
    and under any value of the other attribute, whose tier under *new* is
    below its tier under *old*. It is read off :func:`compute_priority`, not
    written out, so it follows the rules when they change. Under model p1 an
    unknown value raises like an exposed one, so ``internet`` to ``unknown``
    is not lowering, while ``internet`` or ``unknown`` to ``internal`` (and
    ``production`` or ``unknown`` to ``non_production``) is.
    """
    values = SERVICE_CONTEXT_VALUES[attribute]
    if old not in values or new not in values:
        raise ValueError(f"unknown {attribute} value {old!r} or {new!r}")
    if old == new:
        return False
    [other] = [name for name in SERVICE_CONTEXT_VALUES if name != attribute]
    for check_type in CHECK_TYPE_VALUES:
        for severity in PRIORITY_SEVERITY_ORDER:
            for other_value in SERVICE_CONTEXT_VALUES[other]:
                before = compute_priority(
                    PriorityInputs(
                        check_type=check_type,
                        severity=severity,
                        **{attribute: old, other: other_value},  # type: ignore[arg-type]
                    )
                )
                after = compute_priority(
                    PriorityInputs(
                        check_type=check_type,
                        severity=severity,
                        **{attribute: new, other: other_value},  # type: ignore[arg-type]
                    )
                )
                if PRIORITY_TIER_VALUES.index(after.tier) > PRIORITY_TIER_VALUES.index(before.tier):
                    return True
    return False


#: A service context: ``(exposure, environment)``.
ServiceContext = tuple[str, str]

#: What a project with no linked service is read with: the stored tier,
#: computed with both attributes unknown.
NO_SERVICE_CONTEXT: ServiceContext = ("unknown", "unknown")


def _most_urgent_position(check_type: str, severity: str, contexts: set[ServiceContext]) -> int:
    return min(
        PRIORITY_TIER_VALUES.index(
            compute_priority(
                PriorityInputs(
                    check_type=check_type,
                    severity=severity,
                    exposure=exposure,
                    environment=environment,
                )
            ).tier
        )
        for exposure, environment in contexts
    )


def service_set_change_lowers_priority(
    before: Iterable[ServiceContext], after: Iterable[ServiceContext]
) -> bool:
    """Whether changing the services a project is linked to lowers a tier.

    A project's effective service tier is the most urgent tier the priority
    read shows for it: one per linked service
    (:func:`services.finding_priority_read.item_fields`), or the stored tier,
    computed with both attributes unknown, when no service is linked. The
    change lowers priority when there is a finding, of any gate and severity,
    whose effective tier with the *after* services is below the one with the
    *before* services (D3-9, ``service_link``). Read off
    :func:`compute_priority` like :func:`service_change_lowers_priority`.
    """
    old = set(before) or {NO_SERVICE_CONTEXT}
    new = set(after) or {NO_SERVICE_CONTEXT}
    for exposure, environment in old | new:
        if exposure not in PRIORITY_EXPOSURE_VALUES:
            raise ValueError(f"unknown exposure {exposure!r}")
        if environment not in PRIORITY_ENVIRONMENT_VALUES:
            raise ValueError(f"unknown environment {environment!r}")
    if old == new:
        return False
    for check_type in CHECK_TYPE_VALUES:
        for severity in PRIORITY_SEVERITY_ORDER:
            if _most_urgent_position(check_type, severity, new) > _most_urgent_position(
                check_type, severity, old
            ):
                return True
    return False


__all__ = [
    "NO_SERVICE_CONTEXT",
    "ServiceContext",
    "EPSS_GROUP_AT_OR_ABOVE_THRESHOLD",
    "EPSS_GROUP_BELOW_THRESHOLD",
    "EPSS_GROUP_MISSING",
    "SERVICE_CONTEXT_VALUES",
    "PriorityInputs",
    "PriorityResult",
    "compute_priority",
    "service_change_lowers_priority",
    "service_set_change_lowers_priority",
]
