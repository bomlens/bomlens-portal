# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``ScanCreate.commit_sha`` (unit 4-06): which rule refuses what.

The API redacts validation messages (CWE-209), so the integration tests can
only see that ``commit_sha`` was refused. These pin why.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from schemas.scan import ScanCreate

SHA = "0123456789abcdef0123456789abcdef01234567"


def _message(**kwargs: object) -> str:
    with pytest.raises(ValidationError) as caught:
        ScanCreate(**kwargs)  # type: ignore[arg-type]
    return str(caught.value)


def _errors(**body: Any) -> list[tuple[str, tuple[Any, ...], str, Any]]:
    with pytest.raises(ValidationError) as caught:
        ScanCreate.model_validate(body)
    return [(e["type"], e["loc"], e["msg"], e["input"]) for e in caught.value.errors()]


@pytest.mark.parametrize("value", [SHA, None, "", 42, "HEAD"])
def test_switch_off_refuses_the_field_as_an_unknown_one(
    monkeypatch: pytest.MonkeyPatch, value: Any
) -> None:
    """Golden against main: before 0126 ``commit_sha`` was an unknown field,
    and ``extra="forbid"`` refused it whatever its value, ``null`` included.
    With the switch off the error is that error, field for field."""
    monkeypatch.delenv("COMMIT_PINNED_SCANS_ENABLED", raising=False)
    unknown = _errors(not_a_field=value)
    assert unknown == [
        ("extra_forbidden", ("not_a_field",), "Extra inputs are not permitted", value)
    ]
    assert _errors(commit_sha=value) == [
        ("extra_forbidden", ("commit_sha",), "Extra inputs are not permitted", value)
    ]


@pytest.mark.parametrize("raw", ["false", "0", "", "ture", "enabled"])
def test_only_a_true_token_turns_it_on(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", raw)
    assert [e[0] for e in _errors(commit_sha=SHA)] == ["extra_forbidden"]


@pytest.mark.parametrize("raw", ["true", "1", "yes", "on", " TRUE "])
def test_true_tokens_accept_and_lowercase(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", raw)
    assert ScanCreate(commit_sha=SHA.upper()).commit_sha == SHA


def test_absent_commit_is_fine_with_the_switch_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("COMMIT_PINNED_SCANS_ENABLED", raising=False)
    assert ScanCreate().commit_sha is None


@pytest.mark.parametrize("value", ["-" + "a" * 39, "a" * 39, "a" * 40 + "\n", "HEAD", "a b"])
def test_malformed_commit_names_the_shape(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    assert "40 or 64 hexadecimal characters" in _message(commit_sha=value)


def test_non_source_scans_cannot_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    assert "applies only to a source scan" in _message(
        commit_sha=SHA, kind="source", metadata={"source_type": "upload", "archive_id": "x"}
    )
