# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What ``describe_error`` keeps of an exception, and what it leaves out."""

from __future__ import annotations

import importlib
import subprocess

import httpx
import pytest
from billiard.exceptions import SoftTimeLimitExceeded, TimeLimitExceeded
from sqlalchemy.exc import IntegrityError

from services.task_run_errors import (
    MAX_CHARS,
    MESSAGE_TYPES,
    TaskPartsFailed,
    describe_error,
)

SECRET = "S3cretMarker0123456789"


class _PgError(Exception):
    pgcode = "23505"


def _http_error() -> httpx.HTTPStatusError:
    request = httpx.Request("GET", f"https://u:{SECRET}@feed.example/?token={SECRET}")
    return httpx.HTTPStatusError(
        f"503 for {request.url}", request=request, response=httpx.Response(503, request=request)
    )


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ValueError(SECRET), "ValueError"),
        (RuntimeError(f"tool said {SECRET}"), "RuntimeError"),
        (_http_error(), "HTTPStatusError: HTTP 503"),
        (
            IntegrityError("INSERT INTO t VALUES (:a)", {"a": SECRET}, _PgError(SECRET)),
            "IntegrityError: SQLSTATE 23505",
        ),
        (
            subprocess.CalledProcessError(2, ["tool", "--password", SECRET], stderr=SECRET),
            "CalledProcessError: exit status 2",
        ),
        (
            subprocess.TimeoutExpired(["tool", SECRET], 5),
            "TimeoutExpired: the command ran out of time",
        ),
        (
            FileNotFoundError(2, SECRET, f"/tmp/{SECRET}"),
            "FileNotFoundError: [Errno 2] No such file or directory",
        ),
        (SoftTimeLimitExceeded(), "SoftTimeLimitExceeded: the task's soft time limit passed"),
        (
            TimeLimitExceeded(5),
            "TimeLimitExceeded: the task's hard time limit passed and its process was stopped",
        ),
        (TaskPartsFailed("3 of 7 projects failed"), "TaskPartsFailed: 3 of 7 projects failed"),
    ],
)
def test_the_type_and_a_phrase_of_ours_are_kept(error: BaseException, expected: str) -> None:
    assert describe_error(error) == expected


def test_a_forged_sqlstate_is_not_kept() -> None:
    error = _PgError()
    error.pgcode = SECRET

    assert describe_error(error) == "_PgError"


def test_the_place_in_our_code_is_named() -> None:
    try:
        raise ValueError(SECRET)
    except ValueError as exc:
        text = describe_error(exc)

    assert text.startswith("ValueError (tests/unit/services/test_task_run_errors.py:")


def test_the_cause_is_described_by_the_same_rules() -> None:
    error = TaskPartsFailed("1 failed")
    error.__cause__ = ValueError(SECRET)
    error.__cause__.__context__ = ConnectionResetError(104, SECRET)

    assert describe_error(error) == (
        "TaskPartsFailed: 1 failed <- ValueError"
        " <- ConnectionResetError: [Errno 104] Connection reset by peer"
    )


def test_a_suppressed_context_is_left_out() -> None:
    error = ValueError()
    error.__context__ = KeyError()
    error.__suppress_context__ = True

    assert describe_error(error) == "ValueError"


def test_a_chain_that_loops_ends() -> None:
    first, second = ValueError(), KeyError()
    first.__context__, second.__context__ = second, first

    assert describe_error(first) == "ValueError <- KeyError"


def test_a_message_that_cannot_be_read_costs_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(_self: object) -> str:
        raise RuntimeError(SECRET)

    monkeypatch.setattr(TaskPartsFailed, "__str__", _boom)

    error = TaskPartsFailed("x")
    error.__cause__ = KeyError()

    # The rest of the description stays, so this is not the last resort.
    assert describe_error(error) == "TaskPartsFailed <- KeyError"


def test_a_subclass_of_a_listed_type_is_not_listed() -> None:
    class _Louder(TaskPartsFailed):
        pass

    assert describe_error(_Louder(SECRET)) == "_Louder"


def test_a_stored_message_is_filtered_cut_and_printable() -> None:
    # The first token shrinks to ``***``, so the text at the cut is stored, and
    # the URL there has lost the ``@`` that marks its password.
    url = f"https://user:{SECRET * 3}@host/"
    secret_at_the_cut = TaskPartsFailed(f"token={'a' * 1950} {url}")
    assert describe_error(secret_at_the_cut) == "TaskPartsFailed: token=***"

    assert describe_error(TaskPartsFailed("a\x00b\nc\x1b[31m")) == "TaskPartsFailed: a b c [31m"
    assert len(describe_error(TaskPartsFailed("word " * 5000))) == MAX_CHARS


@pytest.mark.parametrize("name", sorted(MESSAGE_TYPES))
def test_a_listed_type_exists_under_its_name(name: str) -> None:
    """The list is strings, so a renamed class would silently drop out."""
    module, _, qualname = name.rpartition(".")
    kind = getattr(importlib.import_module(module), qualname)

    assert f"{kind.__module__}.{kind.__qualname__}" == name
    assert issubclass(kind, Exception)
