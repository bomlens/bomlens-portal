# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The API document names the error answers its routes send."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from api.v1.auth import _mfa_required_response
from core.errors import PROBLEM_CONTENT_TYPE
from main import app
from services.security_check_errors import RunNotFound, SecurityCheckUploadError

_UPLOAD = "/v1/projects/{project_id}/security-checks/sarif"


def _responses(path: str) -> dict[str, Any]:
    responses = app.openapi()["paths"][path]["post"]["responses"]
    assert isinstance(responses, dict)
    return responses


def _error_classes(
    base: type[SecurityCheckUploadError],
) -> Iterator[type[SecurityCheckUploadError]]:
    for cls in base.__subclasses__():
        yield cls
        yield from _error_classes(cls)


def test_the_upload_declares_every_status_its_errors_carry() -> None:
    """Read from the error classes, so a new one cannot be left out."""
    # RunNotFound belongs to the status query, not to the upload.
    classes = set(_error_classes(SecurityCheckUploadError)) - {RunNotFound}
    raised = {cls.status_code for cls in classes}
    assert {404, 408, 409, 413, 415, 429, 503} <= raised

    declared = _responses(_UPLOAD)
    assert {str(code) for code in raised} - set(declared) == set()
    for code in raised:
        assert PROBLEM_CONTENT_TYPE in declared[str(code)]["content"], code


@pytest.mark.parametrize("path", ["/auth/login", "/auth/mfa/verify"])
def test_the_sign_in_steps_declare_the_attempt_limit(path: str) -> None:
    assert PROBLEM_CONTENT_TYPE in _responses(path)["429"]["content"]


def test_sign_in_declares_the_second_factor_answer() -> None:
    """The model in the document is the body the route sends."""
    declared = _responses("/auth/login")["202"]
    ref = declared["content"]["application/json"]["schema"]["$ref"]
    model = app.openapi()["components"]["schemas"][ref.rsplit("/", 1)[-1]]

    sent = _mfa_required_response(SimpleNamespace(id=uuid.uuid4()))  # type: ignore[arg-type]
    assert sent.status_code == 202
    body = json.loads(bytes(sent.body))
    assert set(body) == set(model["properties"]) == set(model["required"])
    assert body["mfa_required"] is True


def test_the_effective_schedule_declares_the_body_of_its_404() -> None:
    """The route sends a problem body, so the document names that model."""
    path = "/v1/scan-schedules/effective/{project_id}"
    declared = app.openapi()["paths"][path]["get"]["responses"]["404"]
    assert declared["description"] == "Project not found."
    schema = declared["content"][PROBLEM_CONTENT_TYPE]["schema"]
    assert schema == {"$ref": "#/components/schemas/ProblemDetail"}
