# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Make the generated OpenAPI spec describe the errors we actually return.

Every error leaves this API through ``core.errors.problem_response``, which
emits RFC 7807 ``application/problem+json``. None of that reached the spec:
FastAPI declares a 422 with ``application/json`` and its own
``HTTPValidationError``, and nothing else. So the document promised one shape
and the server sent another, on every endpoint.

Schema-based fuzzing (``.github/workflows/schemathesis-fuzz.yml``) reported it
as 42 undocumented content types and 62 undocumented status codes. The counts
are misleading: it is not 104 separate mistakes, it is one gap repeated
everywhere, which is why this is fixed in one place rather than across 100+
route decorators.

What gets declared, and on what basis:

* ``422`` - already emitted by FastAPI's validation handler, so it exists on
  every operation that takes input. Only the media type and schema are
  corrected here.
* ``401`` - on everything behind the auth dependency, plus the credential
  endpoints in ``CREDENTIAL_PATHS``. Those take no token but answer 401 when
  the credentials are wrong, which the first pass at this missed.
* ``403`` - on every authenticated operation. Team scoping can reject a caller
  on a collection route as readily as on a single resource, which the first
  pass also missed by keying this to path parameters.
* ``404`` - on operations with a path parameter (the resource may not exist,
  or may not be visible to this caller) and on ``/v1/admin/*``, where
  ``require_super_admin_or_404`` deliberately answers 404 rather than
  confirming a route exists.

Declaring a status an endpoint never actually returns is harmless for a client
and for the fuzzer; failing to declare one it does return is what breaks
generated clients and contract tests. Where the choice is not obvious this
errs toward declaring.

Left alone on purpose: 400, 409 and 503 showed up on a handful of operations
each, and unlike the above they are specific to what those endpoints do. They
belong in the route decorators, next to the code that raises them. A decorator
that gives only a description gets the problem body filled in here.

The same fix-it-once shape applies to authentication (C7): every auth
dependency reads the ``Authorization`` header off ``Request`` directly rather
than through one of ``fastapi.security``'s classes, so FastAPI never had
anything to base ``components.securitySchemes`` on and the spec did not
describe how to authenticate at all. See :func:`describe_security`.
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi

from core.config import (
    block_priority_enabled,
    change_requests_enabled,
    check_policies_write_enabled,
    commit_pinned_scans_enabled,
    commit_status_pending_enabled,
    deployment_priority_enabled,
    deployment_records_enabled,
    gate_checks_enabled,
    gate_field_reflects_exceptions_enabled,
    gate_verdicts_enabled,
    priority_storage_enabled,
    risk_v2_enabled,
    security_check_reported_service_enabled,
    services_enabled,
    slsa_builder_version,
    vcs_connections_enabled,
)
from core.errors import PROBLEM_CONTENT_TYPE
from schemas.policy_gate import (
    BLOCKING_COUNT_OFF,
    BLOCKING_COUNT_ON,
    GATE_CHECK_PRIORITY_FIELDS,
    REASON_CODES_PRIORITY,
)
from schemas.security_finding_read import PRIORITY_ITEM_FIELDS, SORT_DESCRIPTION_PRIORITY
from schemas.vulnerability_detail import VULNERABILITY_PRIORITY_FIELDS

PROBLEM_SCHEMA_NAME = "ProblemDetail"

# RFC 7807 members. `problem_response` also merges caller-supplied extensions
# (for example `oauth_provider_disabled`), which is why this is not sealed with
# additionalProperties: false.
PROBLEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "title": "Problem Detail",
    "description": (
        "RFC 7807 problem detail. Every error response from this API uses this "
        "shape with the media type application/problem+json."
    ),
    "properties": {
        "type": {
            "type": "string",
            "description": "URI identifying the problem type.",
            "example": "about:blank",
        },
        "title": {"type": "string", "description": "Short, human-readable summary."},
        "status": {"type": "integer", "description": "HTTP status code."},
        "detail": {
            "type": ["string", "null"],
            "description": "Explanation specific to this occurrence.",
        },
        "instance": {
            "type": "string",
            "description": "URI reference identifying the specific occurrence.",
        },
    },
    "required": ["type", "title", "status", "instance"],
}

# Routes that answer without a bearer token. Everything else goes through the
# auth dependency and can return 401. This only describes access: the routes'
# own dependencies decide it, and tests/unit/test_openapi_public_paths.py
# compares the two. The webhook routes declare their 401 themselves.
PUBLIC_PATHS: frozenset[str] = frozenset(
    {
        "/health",
        "/health/ready",
        "/metrics",
        "/auth/login",
        "/auth/register",
        "/auth/refresh",
        "/auth/logout",
        "/auth/mfa/verify",
        "/auth/forgot-password",
        "/auth/reset-password",
        # A signed-out visitor can report a crash of the sign-in screen.
        "/v1/client-errors",
        # The delivery's signature or token is the credential.
        "/v1/webhooks/github",
        "/v1/webhooks/gitlab",
        "/v1/webhooks/gitlab/projects/{project_id}/pipeline",
        "/v1/webhooks/github-app",
    }
)

# Public in the sense that they take no bearer token, but they still answer 401
# when the credentials they are given do not check out.
CREDENTIAL_PATHS: frozenset[str] = frozenset(
    {
        "/auth/login",
        "/auth/refresh",
        "/auth/mfa/verify",
    }
)

_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})

#: Error answers that have no body, as ``(path, method, status)``. The metrics
#: route answers an empty 404 whether it is off or the token is wrong.
BODYLESS_ERRORS: frozenset[tuple[str, str, str]] = frozenset({("/metrics", "get", "404")})


def problem_response_entry(description: str) -> dict[str, Any]:
    """One ``responses`` entry with the shape every error of this API has."""
    return {
        "description": description,
        "content": {
            PROBLEM_CONTENT_TYPE: {
                "schema": {"$ref": f"#/components/schemas/{PROBLEM_SCHEMA_NAME}"}
            }
        },
    }


def _is_public(path: str) -> bool:
    if path in PUBLIC_PATHS:
        return True
    # OAuth redirect endpoints are entered by a browser without a bearer token.
    return path.startswith("/auth/oauth/")


def describe_error_responses(schema: dict[str, Any]) -> dict[str, Any]:
    """Add the problem+json error responses to every operation in `schema`."""
    schema.setdefault("components", {}).setdefault("schemas", {})[
        PROBLEM_SCHEMA_NAME
    ] = PROBLEM_SCHEMA

    for path, methods in schema.get("paths", {}).items():
        has_path_param = "{" in path
        is_admin = path.startswith("/v1/admin/")
        for method, operation in methods.items():
            if method.lower() not in _METHODS or not isinstance(operation, dict):
                continue
            responses = operation.setdefault("responses", {})

            # FastAPI's own 422 points at HTTPValidationError as application/json.
            # The handler that actually runs returns problem+json.
            if "422" in responses:
                responses["422"] = problem_response_entry("Validation error")

            authenticated = not _is_public(path)
            if authenticated or path in CREDENTIAL_PATHS:
                responses.setdefault("401", problem_response_entry("Not authenticated"))

            if authenticated:
                responses.setdefault(
                    "403", problem_response_entry("Not permitted for this caller")
                )

            if has_path_param or is_admin:
                responses.setdefault("404", problem_response_entry("Not found"))

            # A route that declares an error with only a description, or with
            # a media type and no schema, still sends a problem body, so name it.
            for code, response in responses.items():
                if code[0] not in "45" or (path, method, code) in BODYLESS_ERRORS:
                    continue
                named = problem_response_entry("")["content"]
                if "content" not in response:
                    response["content"] = named
                    continue
                problem = response["content"].get(PROBLEM_CONTENT_TYPE)
                if problem is not None and "schema" not in problem:
                    problem["schema"] = named[PROBLEM_CONTENT_TYPE]["schema"]

    return schema


BEARER_SECURITY_SCHEME_NAME = "bearerAuth"

BEARER_SECURITY_SCHEME: dict[str, Any] = {
    "type": "http",
    "scheme": "bearer",
    "description": (
        "A JWT access token from POST /auth/login or /auth/refresh. A few "
        "operations also take an API key (`tos_<prefix>_<secret>`, see POST "
        "/v1/api-keys); the rest answer a key with 401. Either is sent as "
        "`Authorization: Bearer <token>`."
    ),
}


def describe_security(schema: dict[str, Any]) -> dict[str, Any]:
    """Register the bearer scheme and apply it to every operation.

    FastAPI only emits ``components.securitySchemes`` when a route depends on
    one of ``fastapi.security``'s classes. Every auth dependency here reads
    the ``Authorization`` header straight off ``Request`` instead
    (``core.security`` / ``core.api_key_auth``), so the generated spec never
    described how to authenticate at all, despite the great majority of
    operations requiring it. Reuses :func:`_is_public` so this can never
    disagree with :func:`describe_error_responses` about which paths need a
    token.
    """
    schema.setdefault("components", {}).setdefault("securitySchemes", {})[
        BEARER_SECURITY_SCHEME_NAME
    ] = BEARER_SECURITY_SCHEME

    for path, methods in schema.get("paths", {}).items():
        public = _is_public(path)
        for method, operation in methods.items():
            if method.lower() not in _METHODS or not isinstance(operation, dict):
                continue
            operation["security"] = [] if public else [{BEARER_SECURITY_SCHEME_NAME: []}]

    return schema


#: Response fields that exist only while a switch is on, by component schema,
#: with the components only those fields reference. The routes behind the same
#: switches leave the document through their route class
#: (``include_in_schema``); a field of a shared model has no route of its own,
#: so it is taken out here.
SWITCHED_FIELDS: tuple[tuple[str, str, Any, tuple[str, ...]], ...] = (
    # The per-axis risk of the current views (unit 3-08). The responses leave
    # the field out themselves while there is none.
    *(
        (model, "risk_v2", risk_v2_enabled, ("RiskV2", "RiskAxis"))
        for model in ("ProjectOverviewResponse", "ProjectGovernance")
    ),
    # Commit-pinned scans (unit 4-06): the scan request's ``commit_sha``.
    # With the switch off the schema refuses the field as it refused it
    # before it existed.
    ("ScanCreate", "commit_sha", commit_pinned_scans_enabled, ()),
    # Per-gate checks on the build gate (unit 4-09). The route leaves the
    # three fields out of the body while the switch is off.
    (
        "GateResultResponse",
        "checks",
        gate_checks_enabled,
        ("GateCheck", "GateCheckCounts", "GateCheckPolicy", "GateCheckPolicySource"),
    ),
    ("GateResultResponse", "overall", gate_checks_enabled, ()),
    ("GateResultResponse", "excepted_count", gate_checks_enabled, ()),
    # Looking at an older scan (unit Q1-13c), part of the pin rule of 4-09.
    ("GateResultResponse", "view", gate_checks_enabled, ()),
    ("GateResultResponse", "current", gate_checks_enabled, ()),
    # The number an exception released, beside each gate verdict (unit
    # Q1-13c). The models leave the field out while there is none.
    *(
        (model, field, gate_field_reflects_exceptions_enabled, ())
        for model, field in (
            ("ActionQueue", "gate_released_count"),
            ("GateResultResponse", "released_by_exception"),
            ("GovernanceGate", "released_by_exception"),
            ("ReleaseSnapshot", "gate_released_by_exception"),
            ("DiffGateDelta", "base_released_by_exception"),
            ("DiffGateDelta", "target_released_by_exception"),
        )
    ),
    (
        "TransitionApprovalListOut",
        "change_requests",
        change_requests_enabled,
        ("ChangeRequestOut",),
    ),
    ("TransitionApprovalListOut", "change_requests_total", change_requests_enabled, ()),
    # Stored finding priorities (unit 3-07): the findings list and detail
    # (the detail is a subclass, so its component repeats the fields) and the
    # Vulnerabilities tab's rows. The models leave the same fields out of the
    # response (``schemas.security_finding_read.SecurityFindingItem``,
    # ``schemas.vulnerability_detail.VulnerabilityListItem``).
    *(
        (model, field, priority_storage_enabled, ("ServicePriority",))
        for model in ("SecurityFindingItem", "SecurityFindingDetail")
        for field in PRIORITY_ITEM_FIELDS
    ),
    *(
        ("VulnerabilityListItem", field, priority_storage_enabled, ())
        for field in VULNERABILITY_PRIORITY_FIELDS
    ),
    # A priority threshold on the check policies (unit 4-23). The models
    # leave the fields out of the answers (``schemas.check_policy``,
    # ``schemas.policy_gate``), and the write refuses the field as unknown.
    *(
        (model, "block_priority", block_priority_enabled, ())
        for model in (
            "CheckPolicyWriteIn",
            "CheckPolicyRowOut",
            "EffectiveCheckPolicyOut",
            "GateCheckPolicy",
        )
    ),
    # Not ``StoredGateCheck``: a stored verdict keeps answering the priority
    # fields it was stored with after the switch is turned off.
    *(
        ("GateCheck", field, block_priority_enabled, ())
        for field in GATE_CHECK_PRIORITY_FIELDS
        if field != "block_priority"
    ),
)

#: Descriptions of fields that exist either way but say more while a switch
#: is on: ``(component, field, switch, text while on, text while off)``.
SWITCHED_DESCRIPTIONS: tuple[tuple[str, str, Any, str, str], ...] = (
    ("GateCheck", "blocking_count", block_priority_enabled, BLOCKING_COUNT_ON, BLOCKING_COUNT_OFF),
    ("GateCheck", "reason_codes", block_priority_enabled, REASON_CODES_PRIORITY, ""),
)

_FINDINGS_LIST = ("/v1/projects/{project_id}/findings", "get")

#: Query parameters that exist only while a switch is on: ``(path, method,
#: parameter, switch)``. With the switch off the route ignores them as it
#: ignores any unknown parameter, so the document leaves them out.
SWITCHED_PARAMETERS: tuple[tuple[str, str, str, Any], ...] = (
    (*_FINDINGS_LIST, "priority_tier", priority_storage_enabled),
    (*_FINDINGS_LIST, "priority_reason", priority_storage_enabled),
    ("/v1/projects/{project_id}/gate-result", "get", "commit_sha", gate_checks_enabled),
    ("/v1/projects/{project_id}/gate-result", "get", "view", gate_checks_enabled),
)

#: One value of a closed query parameter that exists only while a switch is
#: on: ``(path, method, parameter, value, description suffix, switch)``. With
#: the switch off the route refuses the value as it refuses an unknown one, so
#: the document drops it from the enum and the suffix from the description.
SWITCHED_QUERY_VALUES: tuple[tuple[str, str, str, str, str, Any], ...] = (
    (*_FINDINGS_LIST, "sort", "priority", SORT_DESCRIPTION_PRIORITY, priority_storage_enabled),
    # The reason code of priority model p2 (unit 3-14): refused like an
    # unknown value while model p2 is not in force.
    (
        *_FINDINGS_LIST,
        "priority_reason",
        "deployed_production",
        "",
        deployment_priority_enabled,
    ),
)


#: Request body properties that exist only while a switch is on: ``(path,
#: method, media type, property, switch)``. With the switch off the route
#: treats the name as an unknown field (listed in ``ignored_fields``), so the
#: document leaves it out.
SWITCHED_REQUEST_FIELDS: tuple[tuple[str, str, str, str, Any], ...] = tuple(
    (
        "/v1/projects/{project_id}/security-checks/sarif",
        "post",
        "multipart/form-data",
        name,
        security_check_reported_service_enabled,
    )
    for name in ("service", "environment")
)


def _hide_switched_off_parameters(schema: dict[str, Any]) -> None:
    """Drop each :data:`SWITCHED_PARAMETERS` parameter and each
    :data:`SWITCHED_QUERY_VALUES` value whose switch is off."""
    paths = schema.get("paths", {})
    for path, method, media, name, enabled in SWITCHED_REQUEST_FIELDS:
        operation = paths.get(path, {}).get(method)
        if enabled() or operation is None:
            continue
        body = operation.get("requestBody", {}).get("content", {}).get(media, {})
        body.get("schema", {}).get("properties", {}).pop(name, None)
    for path, method, name, enabled in SWITCHED_PARAMETERS:
        operation = paths.get(path, {}).get(method)
        if enabled() or operation is None:
            continue
        operation["parameters"] = [
            p for p in operation.get("parameters", []) if p.get("name") != name
        ]
    for path, method, name, value, suffix, enabled in SWITCHED_QUERY_VALUES:
        operation = paths.get(path, {}).get(method)
        if enabled() or operation is None:
            continue
        for parameter in operation.get("parameters", []):
            if parameter.get("name") != name:
                continue
            for holder in (parameter, parameter.get("schema", {})):
                if isinstance(holder.get("description"), str):
                    holder["description"] = holder["description"].replace(suffix, "")
            schema_ = parameter.get("schema", {})
            # A repeatable parameter carries its values on ``items``.
            for holder in (schema_, schema_.get("items", {})):
                enum = holder.get("enum")
                if isinstance(enum, list):
                    holder["enum"] = [v for v in enum if v != value]
            # A cap of one repeat per value shrinks with the list.
            items = schema_.get("items", {}).get("enum")
            if isinstance(items, list) and isinstance(schema_.get("maxItems"), int):
                schema_["maxItems"] = min(schema_["maxItems"], len(items))


def hide_switched_off_fields(schema: dict[str, Any]) -> dict[str, Any]:
    """Drop each :data:`SWITCHED_FIELDS` field whose switch is off, and the
    components it alone referenced, and put back the descriptions of
    :data:`SWITCHED_DESCRIPTIONS`."""
    _hide_switched_off_parameters(schema)
    components = schema.get("components", {}).get("schemas", {})
    for model, field, enabled, only_for in SWITCHED_FIELDS:
        if enabled():
            continue
        target = components.get(model)
        if target is None:
            continue
        target.get("properties", {}).pop(field, None)
        if field in target.get("required", []):
            target["required"] = [name for name in target["required"] if name != field]
        for name in only_for:
            if f'"#/components/schemas/{name}"' not in json.dumps(schema):
                components.pop(name, None)
    for model, field, enabled, while_on, while_off in SWITCHED_DESCRIPTIONS:
        described = components.get(model, {}).get("properties", {}).get(field)
        if described is not None and not enabled():
            described["description"] = described["description"].replace(
                while_on, while_off
            )
    return schema


def install_openapi(app: FastAPI) -> None:
    """Replace `app.openapi` so the served spec carries the error responses."""

    def _openapi() -> dict[str, Any]:
        # The cache is keyed on the settings that decide which routes and
        # fields are in the document (``SERVICES_ENABLED``, see
        # ``api.v1.services``; ``CHANGE_REQUESTS_ENABLED``, see
        # ``api.v1.change_requests`` and :data:`SWITCHED_FIELDS`;
        # ``CHECK_POLICIES_WRITE_ENABLED``, see ``api.v1.check_policies``;
        # ``PRIORITY_STORAGE_ENABLED``, see :data:`SWITCHED_PARAMETERS`;
        # ``RISK_V2_ENABLED``, see :data:`SWITCHED_FIELDS`;
        # ``COMMIT_PINNED_SCANS_ENABLED``, see :data:`SWITCHED_FIELDS`;
        # ``GATE_CHECKS_ENABLED``, see :data:`SWITCHED_FIELDS` and
        # :data:`SWITCHED_PARAMETERS`;
        # ``SECURITY_CHECK_REPORTED_SERVICE_ENABLED``, see
        # :data:`SWITCHED_REQUEST_FIELDS` and ``api.v1.services``;
        # ``VCS_CONNECTIONS_ENABLED``, see ``api.v1.admin.vcs_connections``;
        # ``DEPLOYMENT_RECORDS_ENABLED``, see ``api.v1.deployments`` and
        # :data:`SWITCHED_QUERY_VALUES`; ``GATE_VERDICTS_ENABLED``, see
        # ``api.v1.gate_verdicts``; ``BLOCK_PRIORITY_ENABLED`` and
        # ``GATE_FIELD_REFLECTS_EXCEPTIONS``, see :data:`SWITCHED_FIELDS`), so
        # a document built under one value is not served under the other.
        key = (
            services_enabled(),
            change_requests_enabled(),
            check_policies_write_enabled(),
            priority_storage_enabled(),
            risk_v2_enabled(),
            commit_pinned_scans_enabled(),
            security_check_reported_service_enabled(),
            gate_checks_enabled(),
            vcs_connections_enabled(),
            deployment_records_enabled(),
            gate_field_reflects_exceptions_enabled(),
            gate_verdicts_enabled(),
            commit_status_pending_enabled(),
            block_priority_enabled(),
            slsa_builder_version(),
        )
        if app.openapi_schema and getattr(app.state, "openapi_schema_key", None) == key:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            # The version the image was built as; "unknown" in a development build.
            version=slsa_builder_version(),
            description=app.description,
            routes=app.routes,
        )
        schema = describe_error_responses(schema)
        schema = hide_switched_off_fields(schema)
        app.openapi_schema = describe_security(schema)
        # Store the key only after a successful build, so a build that
        # raises never leaves the old document under the new key.
        app.state.openapi_schema_key = key
        return app.openapi_schema

    app.openapi = _openapi  # type: ignore[method-assign]
