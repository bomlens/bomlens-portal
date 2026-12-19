# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Validation and normalization of the upload's form fields.

Pure functions over the upload contract (version 1, sections 2.1 and 2.2).
Every value is untrusted. Vocabularies come from
:mod:`models.security_check_vocab` and the ``scan_target`` rule (6.3) from
:mod:`integrations.sarif`; nothing here restates either.

An unknown value for a known field is refused rather than replaced by a
default, because ``trigger`` decides whether a run can be baseline evidence.

The two reported fields of unit 3-09, ``service`` and ``environment``, are
the exception. They are known only while
``SECURITY_CHECK_REPORTED_SERVICE_ENABLED`` is on (:func:`known_fields`), and
a value outside their rules is not stored and is listed in
``ignored_fields`` instead of refusing the upload: they decide nothing (only
a service link suggestion reads them, D3-8), so a malformed one must not cost
the run its evidence.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

from core.config import security_check_reported_service_enabled
from integrations.sarif import SarifError, bound_scan_target_raw, normalize_scan_target
from models.security_check_vocab import (
    CHECK_TYPE_VALUES,
    DEFAULT_REPORTED_OUTCOME,
    DEFAULT_TRIGGER,
    REPORTED_ENVIRONMENT_VALUES,
    REPORTED_OUTCOME_VALUES,
    TRIGGER_VALUES,
)
from services.scan_service import normalize_ref
from services.security_check_errors import UploadInvalidField

#: The file part's name. It is a part, not a field.
FILE_PART_NAME = "sarif"

#: Field names the contract defines. Any other name is ignored and reported.
KNOWN_FIELDS: frozenset[str] = frozenset(
    {
        "check_type",
        "scan_target",
        "commit_sha",
        "executed_at",
        "trigger",
        "run_key",
        "ref",
        "ci_run_url",
        "reported_outcome",
    }
)

#: The optional reported fields of unit 3-09 (D3-8). Known only while
#: ``SECURITY_CHECK_REPORTED_SERVICE_ENABLED`` is on.
REPORTED_FIELDS: frozenset[str] = frozenset({"service", "environment"})

#: After normalization; the same bound as a service name.
REPORTED_SERVICE_MAX_CHARS = 255
#: Letters, marks and digits of any script, and these separators.
REPORTED_SERVICE_PUNCTUATION = frozenset(" ._-/:")

RUN_KEY_MAX_CHARS = 255
REF_MAX_CHARS = 255
CI_RUN_URL_MAX_CHARS = 2048
#: Older than any pipeline that could be uploading. A value before it is a
#: unit mistake or an attempt to sort a run before all others.
EXECUTED_AT_EARLIEST = datetime(2000, 1, 1, tzinfo=UTC)

_COMMIT_SHA = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")
_RFC3339 = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2})[Tt ]([0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})"
)


_WHITESPACE_RUN = re.compile(r"\s+")

#: Unicode's Default_Ignorable_Code_Point ranges (DerivedCoreProperties.txt).
#: Some of them are letters or marks, such as the Hangul fillers (U+115F,
#: U+1160, U+3164, U+FFA0), the combining grapheme joiner (U+034F) and the
#: variation selectors: they pass the category check but draw nothing, so a
#: reported name could look like another. Refused in a reported service.
#: Checked against Unicode 15's list; U+180F is 14.0, U+16FE4 is the Khitan
#: small script filler (a mark that draws nothing, not in the list).
DEFAULT_IGNORABLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
    # Not default ignorable, but a filler that draws nothing either.
    (0x16FE4, 0x16FE4),
)


def is_default_ignorable(ch: str) -> bool:
    point = ord(ch)
    return any(low <= point <= high for low, high in DEFAULT_IGNORABLE_RANGES)


_SCAN_TARGET_REFUSALS = {
    "scan_target_userinfo": "must not contain a user name or password",
    "scan_target_too_long": "is too long",
}


@dataclass(frozen=True)
class UploadFields:
    """The validated fields, with contract defaults applied."""

    check_type: str
    scan_target: str
    scan_target_raw: str | None
    commit_sha: str | None
    executed_at: datetime | None
    trigger: str
    run_key: str | None
    ref: str | None
    ci_run_url: str | None
    reported_outcome: str
    #: Unit 3-09. None when not sent or not accepted.
    reported_service: str | None = None
    reported_environment: str | None = None
    #: Reported fields that were sent with a value this server did not
    #: accept. Listed in ``ignored_fields`` with the unknown names.
    unused_fields: tuple[str, ...] = ()


def _invalid(field: str, why: str) -> UploadInvalidField:
    return UploadInvalidField(f"{field} {why}", field=field)


def has_control_characters(value: str) -> bool:
    return any(unicodedata.category(ch) == "Cc" for ch in value)


def _vocabulary(field: str, value: str, allowed: tuple[str, ...]) -> str:
    # Compared exactly: no case folding, no trimming.
    if value not in allowed:
        raise _invalid(field, "must be one of: " + ", ".join(allowed))
    return value


def parse_executed_at(value: str) -> datetime:
    """RFC 3339 with a mandatory offset, returned in UTC.

    Whether the time is in the future is decided where the receive time is
    known (the INSERT), not here.
    """
    match = _RFC3339.fullmatch(value)
    if match is None:
        raise _invalid("executed_at", "must be an RFC 3339 time with a time zone")
    date_part, time_part, fraction, offset = match.groups()
    # datetime holds microseconds; RFC 3339 allows any number of digits.
    fraction = (fraction or "")[:7]
    offset = "+00:00" if offset in ("Z", "z") else offset
    try:
        parsed = datetime.fromisoformat(f"{date_part}T{time_part}{fraction}{offset}")
        # An offset can push year 1 or year 9999 out of range.
        converted = parsed.astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise _invalid("executed_at", "is not a valid time") from exc
    if converted < EXECUTED_AT_EARLIEST:
        raise _invalid("executed_at", "must not be earlier than 2000-01-01T00:00:00Z")
    return converted


def _scan_target_key(raw: str, check_type: str) -> str:
    """The shared rule (contract 6.3), with its refusals turned into 422.

    The processing step applies the same function, so the upload and a later
    re-normalization cannot disagree about a verdict unit.
    """
    try:
        return normalize_scan_target(raw, check_type=check_type)
    except SarifError as exc:
        # Fixed wording per code: nothing the caller sent is repeated.
        why = _SCAN_TARGET_REFUSALS.get(exc.code, "could not be normalized")
        raise _invalid("scan_target", why) from None


def validate_ci_run_url(value: str) -> str:
    """https only, a host, and no userinfo. The server never requests it."""
    if len(value) > CI_RUN_URL_MAX_CHARS:
        raise _invalid("ci_run_url", f"must be at most {CI_RUN_URL_MAX_CHARS} characters")
    # A backslash is a path separator to a browser and part of the authority to
    # urlsplit, so the two would disagree about which host the link opens.
    if has_control_characters(value) or "\\" in value or any(ch.isspace() for ch in value):
        raise _invalid("ci_run_url", "contains a character a URL may not carry")
    try:
        parts = urlsplit(value)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise _invalid("ci_run_url", "is not a valid URL") from exc
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise _invalid("ci_run_url", "must be an https URL")
    if "@" in parts.netloc:
        raise _invalid("ci_run_url", "must not carry user information")
    return value


def known_fields() -> frozenset[str]:
    """The field names this server reads now. Read once per upload."""
    if security_check_reported_service_enabled():
        return KNOWN_FIELDS | REPORTED_FIELDS
    return KNOWN_FIELDS


def normalize_reported_service(value: str) -> str | None:
    """The stored form of a reported ``service``, or None to leave it out.

    NFKC, whitespace runs folded to one space, trimmed. Then 1 to
    :data:`REPORTED_SERVICE_MAX_CHARS` characters, each a letter, mark or
    digit of any script or one of :data:`REPORTED_SERVICE_PUNCTUATION`, and
    not a default ignorable code point (:data:`DEFAULT_IGNORABLE_RANGES`). So
    no control or format character (bidirectional overrides, zero-width
    characters), no glyphless letter (Hangul fillers), no markup and no quote
    reaches the row. Case is kept; the suggestion compares with
    :func:`service_match_key`.
    """
    folded = _WHITESPACE_RUN.sub(" ", unicodedata.normalize("NFKC", value)).strip()
    if not folded or len(folded) > REPORTED_SERVICE_MAX_CHARS:
        return None
    for ch in folded:
        if ch in REPORTED_SERVICE_PUNCTUATION:
            continue
        if unicodedata.category(ch)[0] not in ("L", "M", "N") or is_default_ignorable(ch):
            return None
    return folded


def service_match_key(name: str) -> str:
    """The form a reported service and a service name are compared in.

    The same steps on both sides: NFKC, white space runs folded to one space,
    trimmed, Unicode case folding, then NFKC again (case folding can leave a
    sequence NFKC would change). So ``Ｐａｙ`` and ``pay`` compare equal, and
    so do two service names that differ only that way.
    """
    folded = _WHITESPACE_RUN.sub(" ", unicodedata.normalize("NFKC", name)).strip()
    return unicodedata.normalize("NFKC", folded.casefold())


def normalize_reported_environment(value: str) -> str | None:
    """The stored form of a reported ``environment``, or None to leave it out.

    Trimmed and lower-cased (ASCII only, so no other script folds into a
    value), then one of :data:`REPORTED_ENVIRONMENT_VALUES`.
    """
    candidate = value.strip()
    if not candidate.isascii():
        return None
    candidate = candidate.lower()
    return candidate if candidate in REPORTED_ENVIRONMENT_VALUES else None


def validate_upload_fields(values: Mapping[str, str]) -> UploadFields:
    """Validate the known fields received. An empty string counts as not sent."""
    sent = {name: value for name, value in values.items() if value != ""}
    reported = {name: sent.pop(name) for name in REPORTED_FIELDS if name in sent}
    for name, value in sent.items():
        # PostgreSQL cannot store U+0000 in any text column.
        if "\x00" in value:
            raise _invalid(name, "must not contain a NUL character")

    check_type = sent.get("check_type")
    if check_type is None:
        raise _invalid("check_type", "is required")
    check_type = _vocabulary("check_type", check_type, CHECK_TYPE_VALUES)

    scan_target_raw = sent.get("scan_target")
    scan_target = ""
    if scan_target_raw is not None:
        # Normalize first: it refuses what may not be stored, and only an
        # accepted value is bounded for the raw column.
        scan_target = _scan_target_key(scan_target_raw, check_type)
        scan_target_raw = bound_scan_target_raw(scan_target_raw, check_type=check_type)

    commit_sha = sent.get("commit_sha")
    if commit_sha is not None:
        if _COMMIT_SHA.fullmatch(commit_sha) is None:
            raise _invalid("commit_sha", "must be 40 or 64 hexadecimal characters")
        commit_sha = commit_sha.lower()

    executed_at_raw = sent.get("executed_at")
    executed_at = None if executed_at_raw is None else parse_executed_at(executed_at_raw)

    trigger = _vocabulary("trigger", sent.get("trigger", DEFAULT_TRIGGER), TRIGGER_VALUES)
    reported_outcome = _vocabulary(
        "reported_outcome",
        sent.get("reported_outcome", DEFAULT_REPORTED_OUTCOME),
        REPORTED_OUTCOME_VALUES,
    )

    run_key = sent.get("run_key")
    if run_key is not None:
        run_key = run_key.strip() or None
    if run_key is not None:
        if len(run_key) > RUN_KEY_MAX_CHARS:
            raise _invalid("run_key", f"must be at most {RUN_KEY_MAX_CHARS} characters")
        if has_control_characters(run_key):
            raise _invalid("run_key", "must not contain control characters")

    ref = sent.get("ref")
    if ref is not None:
        if len(ref) > REF_MAX_CHARS:
            raise _invalid("ref", f"must be at most {REF_MAX_CHARS} characters")
        # Display and filtering only; the shared rule drops a ref it cannot key.
        ref = normalize_ref(ref)

    ci_run_url = sent.get("ci_run_url")
    if ci_run_url is not None:
        ci_run_url = validate_ci_run_url(ci_run_url)

    unused: list[str] = []
    reported_service = None
    if "service" in reported:
        reported_service = normalize_reported_service(reported["service"])
        if reported_service is None:
            unused.append("service")
    reported_environment = None
    if "environment" in reported:
        reported_environment = normalize_reported_environment(reported["environment"])
        if reported_environment is None:
            unused.append("environment")

    return UploadFields(
        check_type=check_type,
        scan_target=scan_target,
        scan_target_raw=scan_target_raw,
        commit_sha=commit_sha,
        executed_at=executed_at,
        trigger=trigger,
        run_key=run_key,
        ref=ref,
        ci_run_url=ci_run_url,
        reported_outcome=reported_outcome,
        reported_service=reported_service,
        reported_environment=reported_environment,
        unused_fields=tuple(unused),
    )


__all__ = [
    "CI_RUN_URL_MAX_CHARS",
    "EXECUTED_AT_EARLIEST",
    "FILE_PART_NAME",
    "KNOWN_FIELDS",
    "REF_MAX_CHARS",
    "REPORTED_FIELDS",
    "REPORTED_SERVICE_MAX_CHARS",
    "REPORTED_SERVICE_PUNCTUATION",
    "RUN_KEY_MAX_CHARS",
    "UploadFields",
    "DEFAULT_IGNORABLE_RANGES",
    "has_control_characters",
    "is_default_ignorable",
    "known_fields",
    "normalize_reported_environment",
    "normalize_reported_service",
    "service_match_key",
    "parse_executed_at",
    "validate_ci_run_url",
    "validate_upload_fields",
]
