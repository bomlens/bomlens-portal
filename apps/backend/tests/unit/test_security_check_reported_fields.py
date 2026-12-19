# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The reported ``service`` and ``environment`` upload fields (unit 3-09),
without a database: normalization, caps, the switch, the parser, the four
copies of the environment vocabulary and what the reference promises.

The database half is ``tests/integration/test_security_check_reported_service.py``.
"""

from __future__ import annotations

import importlib.util
import re
import typing
from pathlib import Path
from types import ModuleType

import pytest

from models.security_check_vocab import REPORTED_ENVIRONMENT_VALUES
from models.security_finding_vocab import SERVICE_ATTRIBUTE_UNKNOWN, SERVICE_ENVIRONMENT_VALUES
from schemas.service import ReportedEnvironment
from services import security_check_fields as fields
from services.security_check_errors import UploadDuplicateField, UploadInvalidField
from services.security_check_multipart import SarifUploadParser
from tests._security_check_upload import BOUNDARY, build_body

SWITCH = "SECURITY_CHECK_REPORTED_SERVICE_ENABLED"
_ROOT = Path(__file__).resolve().parents[4]
_MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "alembic"
    / "versions"
    / "0128_security_check_reported_service.py"
)
_PAGES = (
    "docs-site/docs/reference/sarif-upload-api.md",
    "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/reference/sarif-upload-api.md",
)


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "stored"),
    [
        ("payments", "payments"),
        ("  Payments  API  ", "Payments API"),
        ("a\tb\nc", "a b c"),
        ("a\u2028b", "a b"),  # a line separator is white space
        ("team/payments:eu-1.v2_x", "team/payments:eu-1.v2_x"),
        ("결제 서비스", "결제 서비스"),
        ("ｐａｙ", "pay"),  # NFKC folds full width
        ("Ca\u0301fe", "Cáfe"),  # a combining mark is a mark
        ("x" * 255, "x" * 255),
    ],
)
def test_a_service_is_normalized(raw: str, stored: str) -> None:
    assert fields.normalize_reported_service(raw) == stored


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "x" * 256,
        " " + "x" * 256 + " ",
        "<b>x</b>",
        "a'b",
        'a"b',
        "a;b",
        "a=b",
        "a&b",
        "a@b",
        "a\\b",
        "a`b`",
        "${x}",
        "a\x00b",
        "a\x07b",
        "a\x7fb",
        "a\u202eb",  # bidirectional override
        "a\u200bb",  # zero width space
        "a\ufeffb",  # byte order mark
        "a\ue000b",  # private use
        "a\U0001f600b",  # an emoji is a symbol
    ],
)
def test_a_service_outside_the_rules_is_left_out(raw: str) -> None:
    assert fields.normalize_reported_service(raw) is None


def test_the_service_cap_applies_after_folding() -> None:
    assert fields.normalize_reported_service("a" + " " * 300 + "b") == "a b"
    assert fields.normalize_reported_service("x" * 255 + "  ") == "x" * 255


@pytest.mark.parametrize(
    ("raw", "stored"),
    [
        ("production", "production"),
        (" PRODUCTION ", "production"),
        ("Non_Production", "non_production"),
        ("prod", None),
        ("unknown", None),
        ("non-production", None),
        ("ｐｒｏｄｕｃｔｉｏｎ", None),
        ("productıon", None),  # dotless i would lower to i in some folds
        ("production\x00", None),
        ("", None),
    ],
)
def test_an_environment_is_normalized(raw: str, stored: str | None) -> None:
    assert fields.normalize_reported_environment(raw) == stored


def test_validation_keeps_known_fields_strict_and_reported_ones_lenient() -> None:
    parsed = fields.validate_upload_fields(
        {"check_type": "sast", "service": "<x>", "environment": "production"}
    )
    assert (parsed.reported_service, parsed.reported_environment) == (None, "production")
    assert parsed.unused_fields == ("service",)
    # A NUL in a reported field does not refuse; in any other field it does.
    lenient = fields.validate_upload_fields({"check_type": "sast", "service": "a\x00"})
    assert lenient.unused_fields == ("service",)
    with pytest.raises(Exception, match="NUL"):
        fields.validate_upload_fields({"check_type": "sast", "ref": "a\x00"})


def test_an_empty_value_counts_as_not_sent() -> None:
    parsed = fields.validate_upload_fields({"check_type": "sast", "service": "", "environment": ""})
    assert parsed.unused_fields == ()
    assert (parsed.reported_service, parsed.reported_environment) == (None, None)


# ---------------------------------------------------------------------------
# The switch and the parser
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "on"), [("true", True), ("on", True), ("tru", False), ("", False)]
)
def test_the_switch_needs_an_explicit_true(
    monkeypatch: pytest.MonkeyPatch, value: str, on: bool
) -> None:
    monkeypatch.setenv(SWITCH, value)
    assert (fields.REPORTED_FIELDS <= fields.known_fields()) is on
    assert fields.KNOWN_FIELDS <= fields.known_fields()


def _parse(body: bytes) -> tuple[fields.UploadFields, tuple[str, ...]]:
    parser = SarifUploadParser(BOUNDARY.encode(), max_document_bytes=1 << 20)
    parser.feed(body)
    parsed = parser.finish()
    return parsed.fields, parsed.ignored_fields


def test_off_the_parser_treats_both_as_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SWITCH, raising=False)
    got, ignored = _parse(
        build_body(
            [
                ("check_type", "sast"),
                ("service", "payments"),
                ("environment", "production"),
                ("x-new", "1"),
            ]
        )
    )
    assert ignored == ("service", "environment", "x-new")
    assert (got.reported_service, got.reported_environment) == (None, None)


def test_on_the_parser_stores_and_lists_what_it_left_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    got, ignored = _parse(
        build_body(
            [("check_type", "sast"), ("x-new", "1"), ("service", "pay"), ("environment", "qa")]
        )
    )
    assert ignored == ("x-new", "environment")
    assert (got.reported_service, got.reported_environment) == ("pay", None)


def test_the_switch_is_read_once_per_upload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SWITCH, "true")
    parser = SarifUploadParser(BOUNDARY.encode(), max_document_bytes=1 << 20)
    monkeypatch.setenv(SWITCH, "false")
    parser.feed(build_body([("check_type", "sast"), ("service", "pay")]))
    assert parser.finish().fields.reported_service == "pay"


def test_a_repeated_reported_field_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SWITCH, "true")
    parser = SarifUploadParser(BOUNDARY.encode(), max_document_bytes=1 << 20)
    with pytest.raises(UploadDuplicateField) as caught:
        parser.feed(build_body([("check_type", "sast"), ("service", "a"), ("service", "b")]))
    assert caught.value.extensions.get("field") == "service"


# ---------------------------------------------------------------------------
# One vocabulary in four places
# ---------------------------------------------------------------------------


def _migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("reported_service_0128", _MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_environment_vocabulary_is_the_services_one_without_unknown() -> None:
    expected = tuple(v for v in SERVICE_ENVIRONMENT_VALUES if v != SERVICE_ATTRIBUTE_UNKNOWN)
    assert REPORTED_ENVIRONMENT_VALUES == expected
    assert _migration()._ENVIRONMENTS == REPORTED_ENVIRONMENT_VALUES
    assert typing.get_args(ReportedEnvironment) == REPORTED_ENVIRONMENT_VALUES


def test_the_migration_checks_match_the_model() -> None:
    from sqlalchemy import CheckConstraint, Table

    from models.security_check import SecurityCheckRun

    table = SecurityCheckRun.__table__
    assert isinstance(table, Table)
    model = {
        str(c.name): str(c.sqltext)
        for c in table.constraints
        if isinstance(c, CheckConstraint) and c.name in _migration().CHECKS
    }
    assert set(model) == set(_migration().CHECKS)
    for name, condition in _migration().CHECKS.items():
        assert re.sub(r"\s+", " ", model[name]) == condition


# ---------------------------------------------------------------------------
# The reference states what the code does
# ---------------------------------------------------------------------------


@pytest.fixture(params=_PAGES, ids=("en", "ko"))
def page(request: pytest.FixtureRequest) -> str:
    return (_ROOT / str(request.param)).read_text(encoding="utf-8")


def test_the_reference_lists_the_fields_their_values_and_caps(page: str) -> None:
    start = page.index("{#reported-service}")
    section = page[start : page.index("\n## ", start)]
    rows = [
        [cell.strip() for cell in line.strip("|").split("|")]
        for line in section.splitlines()
        if line.startswith("|")
    ][2:]
    by_name = {row[0].strip("`"): row[1] for row in rows}
    assert set(by_name) == fields.REPORTED_FIELDS
    codes = set(re.findall(r"`([^`]+)`", by_name["environment"]))
    assert codes == set(REPORTED_ENVIRONMENT_VALUES)
    service = by_name["service"]
    assert str(fields.REPORTED_SERVICE_MAX_CHARS) in service
    assert "NFKC" in service
    listed = re.search(r"`([^`]*)`\s*(?:중|$)", service)
    assert listed is not None
    assert set(listed.group(1).split()) == fields.REPORTED_SERVICE_PUNCTUATION - {" "}
    assert "ignored_fields" in section
    assert "link-suggestions" in section


# Review follow-ups (PR #855).


@pytest.mark.parametrize(
    "ch",
    [
        "\u115f",  # Hangul choseong filler
        "\u1160",  # Hangul jungseong filler
        "\u3164",  # Hangul filler
        "\uffa0",  # half-width Hangul filler
        "\u034f",  # combining grapheme joiner
        "\u17b4",  # Khmer vowel inherent aq
        "\u180f",  # Mongolian free variation selector four
        "\ufe0f",  # variation selector 16
        "\U000e0100",  # variation selector 17
        "\U00016fe4",  # Khitan small script filler
    ],
)
def test_a_letter_or_mark_that_draws_nothing_is_refused(ch: str) -> None:
    assert fields.normalize_reported_service(f"pay{ch}ments") is None
    assert fields.normalize_reported_service(ch) is None
    assert fields.normalize_reported_service(f"pay {ch}") is None


def test_every_letter_mark_or_digit_in_the_ignorable_ranges_is_refused() -> None:
    import unicodedata

    passed_the_category_check = [
        point
        for low, high in fields.DEFAULT_IGNORABLE_RANGES
        for point in range(low, high + 1)
        if unicodedata.category(chr(point))[0] in ("L", "M", "N")
    ]
    # The Hangul fillers, U+034F, Khmer, Mongolian, the variation selectors...
    assert len(passed_the_category_check) >= 260
    refused = [
        p for p in passed_the_category_check if fields.normalize_reported_service(f"a{chr(p)}")
    ]
    assert refused == []


def test_the_ignorable_ranges_are_ordered_and_apart() -> None:
    ranges = sorted(fields.DEFAULT_IGNORABLE_RANGES)
    for (_, high), (low, _) in zip(ranges, ranges[1:], strict=False):
        assert high < low
    assert all(low <= high for low, high in ranges)


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("Ｐａｙ", "pay"),
        ("ＰＡＹ-ｘ", "pay-X"),
        ("Payments  API", " payments api "),
        ("Straße", "STRASSE"),
        ("ﬁle", "FILE"),
    ],
)
def test_the_match_key_folds_width_case_and_space(left: str, right: str) -> None:
    assert fields.service_match_key(left) == fields.service_match_key(right)


def test_the_match_key_keeps_what_differs() -> None:
    assert fields.service_match_key("pay-x") != fields.service_match_key("pay_x")
    assert fields.service_match_key("결제") != fields.service_match_key("결재")


@pytest.mark.parametrize("field", ["service", "environment"])
def test_a_reported_value_that_is_not_utf8_is_listed_not_refused(
    monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    body = build_body([("check_type", "sast"), (field, b"\xff\xfe"), ("ref", "main")])  # type: ignore[list-item]
    got, ignored = _parse(body)
    assert ignored == (field,)
    assert (got.reported_service, got.reported_environment) == (None, None)
    assert got.ref == "main"


def test_off_an_undecodable_reported_value_is_an_unknown_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(SWITCH, raising=False)
    _got, ignored = _parse(build_body([("check_type", "sast"), ("service", b"\xff")]))  # type: ignore[list-item]
    assert ignored == ("service",)


def test_a_known_field_that_is_not_utf8_is_still_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    with pytest.raises(UploadInvalidField) as caught:
        _parse(build_body([("check_type", "sast"), ("ref", b"\xff")]))  # type: ignore[list-item]
    assert caught.value.extensions["field"] == "ref"
