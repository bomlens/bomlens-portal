# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the diagnostics file may hold, checked on the schema of what is sent.

The file is handed to people outside the company. A field that takes free text
would carry whatever some row or exception says, so none may exist, however it
came in: a new type, a dict, a nested model of another module or a computed
field. Each of those is put in here to see that the walk notices it.
"""

from __future__ import annotations

import ast
import importlib
import json
import warnings
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pytest
from pydantic import BaseModel, ConfigDict, computed_field
from structlog.testing import capture_logs

from models.scan import SCAN_KIND_VALUES
from schemas import diagnostics as out
from schemas.admin_tasks import TaskRunOut
from services import diagnostics_service as service
from services.admin_health_checks import ComponentName, queue_thresholds
from services.beat_schedule import beat_schedule
from tests._closed_schema import disagreements, open_places

_BACKEND = Path(__file__).resolve().parents[2]
_CONTRACTS = _BACKEND.parents[1] / "tests" / "contracts"

#: The only strings that are neither listed nor a time.
_PATTERNS = {
    out.RELEASE_PATTERN: "the release this is; the build sets it, so its form is checked",
    out.COMMIT_PATTERN: "the commit this was built from; hexadecimal",
    out.REVISION_PATTERN: "a migration; four digits, and any table row may hold another",
}


def _contract(name: str) -> Any:
    return json.loads((_CONTRACTS / name).read_text())


def _open(model: type[BaseModel]) -> list[str]:
    return list(open_places(model.model_json_schema(mode="serialization"), _PATTERNS))


def test_no_field_takes_free_text() -> None:
    assert _open(out.Diagnostics) == []


def test_every_model_refuses_what_it_does_not_name() -> None:
    models = [
        value
        for value in vars(out).values()
        if isinstance(value, type) and issubclass(value, BaseModel) and value is not BaseModel
    ]
    assert len(models) > 20
    for model in models:
        assert issubclass(model, out.Closed), model
        config = model.model_config
        assert config.get("extra") == "forbid" and config.get("strict") is True, model


class _Any(out.Diagnostics):
    more: Any


class _Dict(out.Diagnostics):
    more: dict[str, int]


class _WordOrText(out.Diagnostics):
    more: Literal["ok"] | str


class _Text(out.Diagnostics):
    more: str


class _OtherForm(out.Diagnostics):
    more: list[Literal["ok"] | None | TaskRunOut]


class _NoBounds(out.Diagnostics):
    more: int


class _Computed(out.Diagnostics):
    @computed_field  # type: ignore[prop-decorator]
    @property
    def more(self) -> str:
        return "x"


class _Extra(out.Diagnostics):
    model_config = ConfigDict(extra="allow")


class _NestedModel(BaseModel):
    ok: bool


class _NestedOpen(out.Diagnostics):
    more: _NestedModel


@pytest.mark.parametrize(
    ("model", "place"),
    [
        (_Any, "$.more: anything"),
        (_Dict, "$.more: takes other keys"),
        (_WordOrText, "$.more: free text"),
        (_Text, "$.more: free text"),
        (_OtherForm, "$.more[].error: free text"),
        (_NoBounds, "$.more: a number without bounds"),
        (_Computed, "$.more: free text"),
        (_Extra, "$: takes other keys"),
        (_NestedOpen, "$.more: takes other keys"),
    ],
)
def test_the_walk_notices_a_field_that_opens_the_file(model: type[BaseModel], place: str) -> None:
    assert place in _open(model)


# ---------------------------------------------------------------------------
# The bytes
# ---------------------------------------------------------------------------

SECRET = "Zq7vXw2kTn9rLp4s"


def _valid() -> out.Diagnostics:
    answers = service._Answers()
    now = datetime.now(UTC)
    none: Any = out.Read(failure="error")
    return out.Diagnostics(
        format_version=1,
        created_at=now,
        incomplete_sections=["scale"],
        versions=service._versions(answers),
        health=[],
        vulnerability_database=none,
        scheduled_tasks=out.DiagnosticsScheduledTasks(beat=none, tasks=none),
        queues=none,
        workers=none,
        disk=service._volumes(answers),
        scans=none,
        finished_scans=none,
        scan_stages=service._scan_stages(answers),
        settings=out.Read(data=service._settings()),
        scale=none,
    )


def test_a_valid_file_is_let_through_and_agrees_with_its_schema() -> None:
    payload = service.serialize(_valid())
    schema = out.Diagnostics.model_json_schema(mode="serialization")
    assert list(disagreements(json.loads(payload), schema)) == []


def _with(**changes: Any) -> out.Diagnostics:
    """Past the models' own checks, as ``model_construct`` leaves it."""
    valid = _valid()
    return out.Diagnostics.model_construct(**{**dict(valid), **changes})


@pytest.mark.parametrize(
    "broken",
    [
        pytest.param(lambda: _with(incomplete_sections=[SECRET]), id="a list"),
        pytest.param(
            lambda: _Extra.model_construct(**dict(_valid()), more=SECRET), id="another key"
        ),
        pytest.param(
            lambda: _with(
                health=[
                    out.DiagnosticsComponent.model_construct(
                        name="postgres",
                        status="down",
                        detail_code=SECRET,
                        value=None,
                        failure=None,
                    )
                ]
            ),
            id="a nested model",
        ),
        pytest.param(
            lambda: _with(versions=_valid().versions.model_copy(update={"commit": SECRET})),
            id="a form",
        ),
        pytest.param(
            lambda: _with(scale=out.Read.model_construct(failure=None, data=None)),
            id="neither data nor a failure",
        ),
        pytest.param(
            lambda: _Computed.model_construct(**dict(_valid())), id="a computed field"
        ),
    ],
)
def test_bytes_that_break_the_rules_do_not_leave(broken: Any) -> None:
    document = broken()
    with (
        capture_logs() as logs,
        # Pydantic warns while it writes a value of the wrong kind.
        warnings.catch_warnings(action="ignore"),
        pytest.raises(service.NotReleasable) as refused,
    ):
        service.serialize(document)
    assert SECRET not in repr(logs) + repr(refused.value) + repr(refused.value.__cause__)
    assert [entry["event"] for entry in logs] == ["diagnostics.not_releasable"]


# ---------------------------------------------------------------------------
# The lists
# ---------------------------------------------------------------------------


def test_the_lists_are_the_contracts() -> None:
    contract = _contract("diagnostics.json")
    assert list(out.SECTIONS) == contract["sections"]
    assert list(out.FAILURES) == contract["failures"]
    assert list(out.HEALTH_FAILURES) == contract["health_failures"]
    assert list(out.TASK_DETAIL_CODES) == contract["task_detail_codes"]
    assert list(out.HEALTH_DETAIL_CODES) == _contract("health-detail-codes.json")["codes"]
    assert list(out.SCHEDULE_NAMES) == _contract("task-schedules.json")["schedules"]


def test_every_section_is_a_field_of_the_file() -> None:
    fields = set(out.Diagnostics.model_fields)
    assert fields - set(out.SECTIONS) == {"format_version", "created_at", "incomplete_sections"}
    assert set(out.SECTIONS) <= fields


def test_the_lists_cover_what_the_services_name() -> None:
    assert set(out.HEALTH_COMPONENTS) == set(ComponentName.__args__)  # type: ignore[attr-defined]
    assert set(beat_schedule()) <= set(out.SCHEDULE_NAMES)
    queues = _contract("queue-names.json")
    assert set(out.QUEUE_NAMES) == {
        value for key, value in queues.items() if key.endswith("_queue")
    }
    assert set(queue_thresholds()) < set(out.QUEUE_NAMES)
    assert set(service._SCALE_TABLES) == set(out.DiagnosticsScale.model_fields)
    assert SCAN_KIND_VALUES == out.ScanKind.__args__  # type: ignore[attr-defined]


def _recorded_detail_codes() -> set[str]:
    """What the tasks put under ``detail_code``, resolved through the module."""
    found: set[str] = set()
    for path in sorted((_BACKEND / "tasks").rglob("*.py")):
        tree = ast.parse(path.read_text())
        values: list[ast.expr] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Subscript)
                and isinstance(target.slice, ast.Constant)
                and target.slice.value == "detail_code"
                for target in node.targets
            ):
                values.append(node.value)
            elif isinstance(node, ast.keyword) and node.arg == "detail_code":
                values.append(node.value)
            elif isinstance(node, ast.Dict):
                values += [
                    value
                    for key, value in zip(node.keys, node.values, strict=True)
                    if isinstance(key, ast.Constant) and key.value == "detail_code"
                ]
        if not values:
            continue
        module = importlib.import_module(
            ".".join(path.relative_to(_BACKEND).with_suffix("").parts)
        )
        for value in values:
            branches = [value.body, value.orelse] if isinstance(value, ast.IfExp) else [value]
            for branch in branches:
                if isinstance(branch, ast.Constant):
                    found.add(str(branch.value))
                else:
                    assert isinstance(branch, ast.Name), ast.dump(branch)
                    found.add(getattr(module, branch.id))
    return found


def test_the_task_detail_codes_are_the_ones_the_tasks_record() -> None:
    from models import task_run

    own = {
        task_run.TASK_RUN_CANCELLED,
        task_run.TASK_RUN_EXPIRED,
        task_run.TASK_RUN_REDELIVERED,
    }
    assert _recorded_detail_codes() | own == set(out.TASK_DETAIL_CODES)


# ---------------------------------------------------------------------------
# Words that look like listed ones
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("0.31.0", "0.31.0"),
        ("1.0.0-rc.2", "1.0.0-rc.2"),
        ("unknown", "unknown"),
        ("0.31.0-" + SECRET, "other"),
        ("0.31.0\n", "other"),
        ("0.31.0 internal-host", "other"),
        ("9134520877", "other"),
    ],
)
def test_a_release_is_shown_only_in_its_own_form(
    monkeypatch: pytest.MonkeyPatch, value: str, shown: str
) -> None:
    assert service._shaped(value, out.RELEASE_PATTERN) == shown
    if value == value.strip():  # the setting is read without the space around it
        monkeypatch.setenv("TRUSTEDOSS_VERSION", value)
        assert service._versions(service._Answers()).product == shown


@pytest.mark.parametrize(
    ("reason", "shown"),
    [
        (None, None),
        ("trivy_timeout", "trivy_timeout"),
        (f"unexpected:{SECRET}", "unexpected"),
        (f"unexpected {SECRET}", "other"),
        ("empty_catalog", "other"),
        (SECRET, "other"),
    ],
)
def test_a_skip_reason_is_a_listed_one(reason: str | None, shown: str | None) -> None:
    assert service._skipped_reason(reason) == shown


@pytest.mark.parametrize(
    ("estimate", "shown"),
    [
        (None, "unknown"),
        (-1.0, "unknown"),
        (0.0, "0"),
        (9.0, "1-9"),
        (10.0, "10-99"),
        (999_999.0, "100000-999999"),
        (1_000_000.0, "1000000-9999999"),
        (10_000_000.0, "10000000+"),
        (4e12, "10000000+"),
    ],
)
def test_a_row_count_is_only_an_order_of_magnitude(estimate: float | None, shown: str) -> None:
    assert service.bucket(estimate) == shown


def test_each_size_is_of_its_own_table() -> None:
    answers = service._Answers()
    answers.found["scale"] = {
        "users": 1.0,
        "groups": 10.0,
        "projects": 100.0,
        "scans": 1_000.0,
        "vulnerabilities": 10_000.0,
    }
    assert service._scale_of(answers).model_dump() == {
        "users": "1-9",
        "teams": "10-99",
        "projects": "100-999",
        "scans": "1000-9999",
        "vulnerabilities": "10000-99999",
    }


@pytest.mark.parametrize("commit", ["0567434c", "0567434cab", "0567434cabcd"])
def test_a_commit_has_the_length_a_build_gives_it(commit: str) -> None:
    """Seven characters from the release workflow, or all of them."""
    assert service._shaped(commit, out.COMMIT_PATTERN) == "other"
    for good in (commit[:7], commit[:4] * 10):
        assert service._shaped(good, out.COMMIT_PATTERN) == good
