# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Code host adapters against recorded host answers (unit 4-07).

GitLab answers are the 4-00 recordings (``tests/fixtures/vcs/gitlab_api.json``);
GitHub answers are the published documentation examples
(``github_api.json``). Nothing here reaches a network: every client is an
``httpx.MockTransport``.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
from structlog.testing import capture_logs

from integrations.vcs import (
    GitHubAdapter,
    GitLabAdapter,
    VcsBadGateway,
    VcsCredential,
    VcsHostNotAllowed,
    VcsInputError,
    VcsNotFound,
    VcsRefused,
    VcsUnauthorized,
    adapter_for,
)

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "vcs"
GITLAB = json.loads((FIXTURES / "gitlab_api.json").read_text())
GITHUB = json.loads((FIXTURES / "github_api.json").read_text())

TOKEN = "glpat-adapter-test-token-0000"  # noqa: S105
SHA = "01638f42a1b2c3d4e5f60718293a4b5c6d7e8f90"
GL_BASE = "https://gitlab.example.com/api/v4"
GH_BASE = "https://api.github.com"


class Recorder:
    def __init__(self, script: list[Any]) -> None:
        self.script = list(script)
        self.calls: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        answer = self.script.pop(0)
        if isinstance(answer, Exception):
            raise answer
        status, payload, *headers = answer
        return httpx.Response(
            status, json=payload, request=request, headers=headers[0] if headers else None
        )


def _gitlab(recorder: Recorder, base: str = GL_BASE) -> GitLabAdapter:
    credential = VcsCredential(host_kind="gitlab", api_base_url=base, token=TOKEN)
    client = httpx.AsyncClient(transport=httpx.MockTransport(recorder))
    adapter = adapter_for(credential, http_client=client)
    assert isinstance(adapter, GitLabAdapter)
    return adapter


def _github(recorder: Recorder) -> GitHubAdapter:
    credential = VcsCredential(host_kind="github", api_base_url=GH_BASE, token=TOKEN)
    client = httpx.AsyncClient(transport=httpx.MockTransport(recorder))
    adapter = adapter_for(credential, http_client=client)
    assert isinstance(adapter, GitHubAdapter)
    return adapter


def _body(request: httpx.Request) -> Any:
    return json.loads(request.content.decode())


# -- GitLab ---------------------------------------------------------------


async def test_gitlab_post_names_the_pipeline_and_never_a_ref() -> None:
    recorder = Recorder([(201, GITLAB["post_status_201"])])
    posted = await _gitlab(recorder).post_commit_status(
        repo_full_name="osp/gate-probe",
        sha=SHA,
        state="pending",
        name="bomlens-portal/probe-a",
        description="BomLens Portal gate",
        target_url="https://portal.example.com/projects/p",
        pipeline_id=3045182,
    )
    request = recorder.calls[0]
    assert request.method == "POST"
    assert str(request.url) == f"{GL_BASE}/projects/osp%2Fgate-probe/statuses/{SHA}"
    assert request.headers["PRIVATE-TOKEN"] == TOKEN
    body = _body(request)
    assert body == {
        "state": "pending",
        "name": "bomlens-portal/probe-a",
        "pipeline_id": 3045182,
        "description": "BomLens Portal gate",
        "target_url": "https://portal.example.com/projects/p",
    }
    assert "ref" not in body
    assert posted.unchanged is False
    assert posted.status is not None
    assert posted.status.state == "pending"
    assert posted.status.pipeline_id == 3045182
    assert posted.status.author.id == "4021"
    assert posted.status.author.username == "probe-owner"


@pytest.mark.parametrize("pipeline_id", [None, 0, -1, True, "3045182"])
async def test_gitlab_post_without_a_pipeline_is_refused_before_any_request(
    pipeline_id: Any,
) -> None:
    recorder = Recorder([])
    with pytest.raises(VcsInputError, match="pipeline_id"):
        await _gitlab(recorder).post_commit_status(
            repo_full_name="osp/gate-probe",
            sha=SHA,
            state="success",
            name="bomlens-portal/x",
            pipeline_id=pipeline_id,
        )
    assert recorder.calls == []


def _listed(name: str, state: str, pipeline_id: int) -> list[dict[str, Any]]:
    return [{"id": 1, "name": name, "status": state, "pipeline_id": pipeline_id}]


@pytest.mark.parametrize("answer", ["same_state_400_pending", "same_state_400_running"])
async def test_gitlab_same_state_400_is_success(answer: str) -> None:
    """The transition message, and the status read back in the asked-for
    state on that pipeline."""
    recorder = Recorder(
        [(400, GITLAB[answer]), (200, _listed("bomlens-portal/probe-a", "pending", 3045182))]
    )
    posted = await _gitlab(recorder).post_commit_status(
        repo_full_name="osp/gate-probe",
        sha=SHA,
        state="pending",
        name="bomlens-portal/probe-a",
        pipeline_id=3045182,
    )
    assert posted.unchanged is True
    assert posted.status is None


@pytest.mark.parametrize(
    "listed",
    [
        # Another state: GitLab refused a real transition (success to pending).
        [{"id": 1, "name": "bomlens-portal/probe-a", "status": "success", "pipeline_id": 3045182}],
        # Another status name in the asked-for state.
        [{"id": 1, "name": "bomlens-portal/other", "status": "pending", "pipeline_id": 3045182}],
        # Another pipeline.
        [{"id": 1, "name": "bomlens-portal/probe-a", "status": "pending", "pipeline_id": 7}],
        [],
    ],
)
async def test_gitlab_refused_transition_to_another_state_is_refused(
    listed: list[dict[str, Any]],
) -> None:
    recorder = Recorder([(400, GITLAB["same_state_400_pending"]), (200, listed)])
    with pytest.raises(VcsRefused) as caught:
        await _gitlab(recorder).post_commit_status(
            repo_full_name="osp/gate-probe",
            sha=SHA,
            state="pending",
            name="bomlens-portal/probe-a",
            pipeline_id=3045182,
        )
    assert caught.value.response_code == 400


async def test_gitlab_refused_transition_with_a_failed_read_back_is_refused() -> None:
    recorder = Recorder([(400, GITLAB["same_state_400_pending"]), (500, {"message": "x"})])
    with pytest.raises(VcsRefused):
        await _gitlab(recorder).post_commit_status(
            repo_full_name="osp/gate-probe",
            sha=SHA,
            state="pending",
            name="bomlens-portal/probe-a",
            pipeline_id=3045182,
        )


@pytest.mark.parametrize(
    "payload", [GITLAB["description_400"], GITLAB["target_url_400"], "not json"]
)
async def test_gitlab_other_400_is_an_error(payload: Any) -> None:
    recorder = Recorder([(400, payload)])
    with pytest.raises(VcsBadGateway, match="unexpected 400") as caught:
        await _gitlab(recorder).post_commit_status(
            repo_full_name="osp/gate-probe",
            sha=SHA,
            state="failed",
            name="bomlens-portal/probe-a",
            pipeline_id=3045182,
        )
    # The host's body is never echoed into the error.
    assert "too long" not in str(caught.value)


async def test_gitlab_400_body_that_is_not_json_is_not_same_state() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, content=b"<html>", request=request)

    credential = VcsCredential(host_kind="gitlab", api_base_url=GL_BASE, token=TOKEN)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        with pytest.raises(VcsBadGateway):
            await adapter_for(credential, http_client=client).post_commit_status(
                repo_full_name="osp/gate-probe",
                sha=SHA,
                state="failed",
                name="bomlens-portal/probe-a",
                pipeline_id=1,
            )


async def test_gitlab_same_state_message_as_a_list() -> None:
    recorder = Recorder(
        [
            (400, {"message": ["Cannot transition status via :run from :running"]}),
            (200, _listed("n", "running", 1)),
        ]
    )
    posted = await _gitlab(recorder).post_commit_status(
        repo_full_name="osp/gate-probe", sha=SHA, state="running", name="n", pipeline_id=1
    )
    assert posted.unchanged is True


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (401, VcsUnauthorized),
        (403, VcsUnauthorized),
        (404, VcsNotFound),
        (500, VcsBadGateway),
        (302, VcsBadGateway),
    ],
)
async def test_gitlab_post_status_codes(status: int, error: type[Exception]) -> None:
    recorder = Recorder(
        [(status, GITLAB["pipeline_mismatch_404"], {"location": "https://evil.example/"})]
    )
    with pytest.raises(error):
        await _gitlab(recorder).post_commit_status(
            repo_full_name="osp/gate-probe", sha=SHA, state="success", name="n", pipeline_id=9
        )
    # A redirect is not followed: one request, to the API host.
    assert len(recorder.calls) == 1


async def test_gitlab_post_transport_error_names_no_url() -> None:
    recorder = Recorder([httpx.ConnectError(f"cannot reach {GL_BASE}?private_token={TOKEN}")])
    with pytest.raises(VcsBadGateway) as caught:
        await _gitlab(recorder).post_commit_status(
            repo_full_name="osp/gate-probe", sha=SHA, state="success", name="n", pipeline_id=9
        )
    assert TOKEN not in str(caught.value)
    assert str(caught.value) == "gitlab post-status failed: ConnectError"


async def test_gitlab_post_201_that_is_not_json() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, content=b"ok", request=request)

    credential = VcsCredential(host_kind="gitlab", api_base_url=GL_BASE, token=TOKEN)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        with pytest.raises(VcsBadGateway, match="not JSON"):
            await adapter_for(credential, http_client=client).post_commit_status(
                repo_full_name="osp/gate-probe", sha=SHA, state="success", name="n", pipeline_id=1
            )


async def test_gitlab_post_clips_the_description_to_255() -> None:
    recorder = Recorder([(201, GITLAB["post_status_201"])])
    await _gitlab(recorder).post_commit_status(
        repo_full_name="osp/gate-probe",
        sha=SHA,
        state="success",
        name="bomlens-portal/x",
        description="d" * 300,
        pipeline_id=1,
    )
    assert len(_body(recorder.calls[0])["description"]) == 255


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"name": "bomlens portal/x"}, "status name"),
        ({"name": "bomlens-portal/프로젝트"}, "status name"),
        ({"name": "x" * 256}, "status name"),
        ({"name": ""}, "status name"),
        ({"sha": "ABC"}, "sha"),
        ({"sha": SHA.upper()}, "sha"),
        ({"state": "error"}, "state"),
        ({"target_url": "javascript:alert(1)"}, "target_url"),
        ({"target_url": "https://"}, "target_url"),
        ({"repo_full_name": "osp"}, "repo_full_name"),
        ({"repo_full_name": "../etc/passwd"}, "repo_full_name"),
    ],
)
async def test_gitlab_post_refuses_bad_input_before_any_request(
    kwargs: dict[str, Any], match: str
) -> None:
    arguments: dict[str, Any] = {
        "repo_full_name": "osp/gate-probe",
        "sha": SHA,
        "state": "success",
        "name": "bomlens-portal/x",
        "pipeline_id": 1,
    }
    arguments.update(kwargs)
    recorder = Recorder([])
    with pytest.raises(VcsInputError, match=match):
        await _gitlab(recorder).post_commit_status(**arguments)
    assert recorder.calls == []


async def test_gitlab_list_carries_authors() -> None:
    recorder = Recorder([(200, GITLAB["list_statuses_default"])])
    statuses = await _gitlab(recorder).list_commit_statuses(
        repo_full_name="osp/gate-probe", sha=SHA, pipeline_id=3045182
    )
    request = recorder.calls[0]
    assert request.url.raw_path.decode().split("?")[0] == (
        f"/api/v4/projects/osp%2Fgate-probe/repository/commits/{SHA}/statuses"
    )
    assert request.url.params["pipeline_id"] == "3045182"
    assert request.url.params["per_page"] == "100"
    assert "all" not in request.url.params
    assert [(s.name, s.state, s.author.id) for s in statuses] == [
        ("bomlens-portal/probe-a", "canceled", "4021")
    ]


async def test_gitlab_list_without_pipeline_and_odd_entries() -> None:
    recorder = Recorder([(200, [{"id": 1, "status": "success", "name": "x", "author": None}])])
    statuses = await _gitlab(recorder).list_commit_statuses(repo_full_name="a/b", sha=SHA)
    assert "pipeline_id" not in recorder.calls[0].url.params
    assert statuses[0].author.id is None
    assert statuses[0].pipeline_id is None


@pytest.mark.parametrize("payload", [{"not": "a list"}, ["not an object"]])
async def test_gitlab_list_refuses_a_malformed_answer(payload: Any) -> None:
    with pytest.raises(VcsBadGateway):
        await _gitlab(Recorder([(200, payload)])).list_commit_statuses(
            repo_full_name="a/b", sha=SHA
        )


async def test_gitlab_merge_settings() -> None:
    settings = await _gitlab(Recorder([(200, GITLAB["project"])])).get_merge_settings(
        repo_full_name="osp/gate-probe"
    )
    assert settings.default_branch == "main"
    assert settings.requires_passing_checks is True
    assert settings.required_check_names is None
    assert settings.allows_skipped_pipeline is None
    assert settings.merge_results_pipelines is True
    assert settings.merge_trains is False


async def test_gitlab_merge_settings_refuse_a_malformed_answer() -> None:
    with pytest.raises(VcsBadGateway):
        await _gitlab(Recorder([(200, ["x"])])).get_merge_settings(repo_full_name="a/b")


async def test_gitlab_token_user() -> None:
    recorder = Recorder([(200, GITLAB["user"])])
    user = await _gitlab(recorder).get_token_user()
    assert (user.id, user.username) == ("4021", "probe-owner")
    assert str(recorder.calls[0].url) == f"{GL_BASE}/user"


@pytest.mark.parametrize("payload", [{"username": "x"}, ["x"]])
async def test_token_user_without_an_id_is_refused(payload: Any) -> None:
    with pytest.raises(VcsBadGateway):
        await _gitlab(Recorder([(200, payload)])).get_token_user()
    with pytest.raises(VcsBadGateway):
        await _github(Recorder([(200, payload)])).get_token_user()


async def test_gitlab_under_a_prefix_keeps_its_prefix() -> None:
    recorder = Recorder([(200, GITLAB["user"])])
    await _gitlab(recorder, base="https://example.com/gitlab/api/v4").get_token_user()
    assert str(recorder.calls[0].url) == "https://example.com/gitlab/api/v4/user"


# -- GitHub ---------------------------------------------------------------


async def test_github_post_maps_states_and_ignores_pipeline() -> None:
    recorder = Recorder([(201, GITHUB["post_status_201"])] * 5)
    adapter = _github(recorder)
    for state in ("pending", "running", "success", "failed", "canceled"):
        await adapter.post_commit_status(
            repo_full_name="octocat/Hello-World",
            sha="6dcb09b5b57875f334f61aebed695e2e4193db5e",
            state=state,
            name="bomlens-portal/hello",
            description="d",
            target_url="https://portal.example.com/x",
            pipeline_id=12,
        )
    sent = [_body(c)["state"] for c in recorder.calls]
    assert sent == ["pending", "pending", "success", "failure", "error"]
    first = recorder.calls[0]
    assert str(first.url) == (
        f"{GH_BASE}/repos/octocat/Hello-World/statuses/6dcb09b5b57875f334f61aebed695e2e4193db5e"
    )
    assert first.headers["Authorization"] == f"Bearer {TOKEN}"
    assert _body(first)["context"] == "bomlens-portal/hello"
    assert "pipeline_id" not in _body(first)


async def test_github_post_without_optional_fields() -> None:
    recorder = Recorder([(201, GITHUB["post_status_201"])])
    posted = await _github(recorder).post_commit_status(
        repo_full_name="octocat/Hello-World",
        sha="6dcb09b5b57875f334f61aebed695e2e4193db5e",
        state="success",
        name="bomlens-portal/hello",
    )
    assert _body(recorder.calls[0]) == {"state": "success", "context": "bomlens-portal/hello"}
    assert posted.status is not None
    assert posted.status.author.username == "octocat"


async def test_github_list_maps_states_and_keeps_authors() -> None:
    recorder = Recorder([(200, GITHUB["list_statuses"])])
    statuses = await _github(recorder).list_commit_statuses(
        repo_full_name="octocat/Hello-World", sha="6dcb09b5b57875f334f61aebed695e2e4193db5e"
    )
    assert [(s.name, s.state, s.host_state, s.author.id) for s in statuses] == [
        ("continuous-integration/jenkins", "success", "success", "1"),
        ("bomlens-portal/hello", "failed", "failure", "77"),
        ("other", "failed", "error", "1"),
    ]


async def test_github_list_refuses_a_malformed_answer() -> None:
    with pytest.raises(VcsBadGateway):
        await _github(Recorder([(200, {})])).list_commit_statuses(
            repo_full_name="a/b", sha="6dcb09b5b57875f334f61aebed695e2e4193db5e"
        )
    with pytest.raises(VcsBadGateway):
        await _github(Recorder([(200, [1])])).list_commit_statuses(
            repo_full_name="a/b", sha="6dcb09b5b57875f334f61aebed695e2e4193db5e"
        )


async def test_github_refuses_a_three_part_repo() -> None:
    with pytest.raises(VcsInputError):
        await _github(Recorder([])).get_merge_settings(repo_full_name="a/b/c")


async def test_github_merge_settings_with_required_checks() -> None:
    recorder = Recorder([(200, GITHUB["repository"]), (200, GITHUB["required_status_checks"])])
    settings = await _github(recorder).get_merge_settings(repo_full_name="octocat/Hello-World")
    assert recorder.calls[1].url.path == (
        "/repos/octocat/Hello-World/branches/main/protection/required_status_checks"
    )
    assert settings.requires_passing_checks is True
    assert settings.required_check_names == (
        "continuous-integration/travis-ci",
        "bomlens-portal/hello",
    )


async def test_github_merge_settings_unprotected_branch() -> None:
    recorder = Recorder([(200, GITHUB["repository"]), (404, GITHUB["branch_not_protected_404"])])
    settings = await _github(recorder).get_merge_settings(repo_full_name="octocat/Hello-World")
    assert settings.requires_passing_checks is False
    assert settings.required_check_names == ()


async def test_github_merge_settings_without_a_default_branch() -> None:
    settings = await _github(Recorder([(200, {"id": 1})])).get_merge_settings(
        repo_full_name="octocat/Hello-World"
    )
    assert settings.default_branch is None
    assert settings.requires_passing_checks is None


async def test_github_merge_settings_with_empty_checks() -> None:
    recorder = Recorder([(200, GITHUB["repository"]), (200, {"contexts": [], "checks": [{}]})])
    settings = await _github(recorder).get_merge_settings(repo_full_name="octocat/Hello-World")
    assert settings.requires_passing_checks is False


async def test_github_branch_name_is_encoded() -> None:
    recorder = Recorder(
        [(200, {"default_branch": "release/1.0"}), (200, GITHUB["required_status_checks"])]
    )
    await _github(recorder).get_merge_settings(repo_full_name="octocat/Hello-World")
    assert "/branches/release%2F1.0/protection" in str(recorder.calls[1].url)


async def test_github_token_user() -> None:
    user = await _github(Recorder([(200, GITHUB["user"])])).get_token_user()
    assert (user.id, user.username) == ("1", "octocat")


async def test_github_json_answer_that_is_not_json() -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<html>", request=request)

    credential = VcsCredential(host_kind="github", api_base_url=GH_BASE, token=TOKEN)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        with pytest.raises(VcsBadGateway, match="not JSON"):
            await adapter_for(credential, http_client=client).get_token_user()


# -- shared safety --------------------------------------------------------


async def test_a_request_outside_the_api_host_is_refused() -> None:
    recorder = Recorder([])
    adapter = _gitlab(recorder)
    for url in (
        "https://evil.example/api/v4/user",
        "http://gitlab.example.com/api/v4/user",
        "https://gitlab.example.com:8443/api/v4/user",
        "https://gitlab.example.com/api/v4x/user",
        "https://gitlab.example.com/other",
        "https://user:pw@gitlab.example.com/api/v4/user",
    ):
        with pytest.raises(VcsHostNotAllowed) as caught:
            await adapter._send("GET", url)
        assert "evil" not in str(caught.value)
    assert recorder.calls == []


def test_a_credential_never_shows_its_token() -> None:
    credential = VcsCredential(host_kind="gitlab", api_base_url=GL_BASE, token=TOKEN)
    assert TOKEN not in repr(credential)
    assert TOKEN not in str(credential)


def test_adapter_refuses_mismatched_or_bad_credentials() -> None:
    with pytest.raises(VcsInputError):
        GitLabAdapter(VcsCredential(host_kind="github", api_base_url=GH_BASE, token=TOKEN))
    with pytest.raises(VcsInputError):
        GitLabAdapter(VcsCredential(host_kind="gitlab", api_base_url="ftp://x", token=TOKEN))
    with pytest.raises(VcsInputError):
        adapter_for(VcsCredential(host_kind="bitbucket", api_base_url=GH_BASE, token=TOKEN))  # type: ignore[arg-type]


async def test_an_adapter_closes_only_the_client_it_opened(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = Recorder([(200, GITLAB["user"])])
    real = httpx.AsyncClient
    opened: list[httpx.AsyncClient] = []

    def factory(**kwargs: Any) -> httpx.AsyncClient:
        client = real(transport=httpx.MockTransport(recorder), **kwargs)
        opened.append(client)
        return client

    monkeypatch.setattr("integrations.vcs.base.httpx.AsyncClient", factory)
    credential = VcsCredential(
        host_kind="gitlab", api_base_url=GL_BASE, token=TOKEN, source="deployment_default"
    )
    async with adapter_for(credential, timeout=3.0) as adapter:
        await adapter.get_token_user()
    assert opened[0].is_closed
    assert opened[0].timeout.connect == 3.0

    injected = real(transport=httpx.MockTransport(Recorder([(200, GITLAB["user"])])))
    async with adapter_for(credential, http_client=injected) as adapter:
        await adapter.get_token_user()
    assert not injected.is_closed
    await injected.aclose()


async def test_the_token_is_in_no_log_line_or_error(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    script = [
        (401, {"message": f"401 Unauthorized {TOKEN}"}),
        (500, {"message": TOKEN}),
        httpx.ReadTimeout(TOKEN),
        (200, [{"id": 1, "body": TOKEN}]),
    ]
    recorder = Recorder(script)
    adapter = _gitlab(recorder)
    errors: list[str] = []
    with capture_logs() as logs:
        for _ in range(3):
            try:
                await adapter.get_token_user()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{exc!r} {exc}")
        await adapter.list_commit_statuses(repo_full_name="a/b", sha=SHA)
    assert all(TOKEN not in e for e in errors), errors
    assert TOKEN not in json.dumps(logs, default=str)
    assert TOKEN not in caplog.text


# -- PR #861 review: connection paths ---------------------------------------


def _connection(host_kind: str, base: str, **over: Any) -> VcsCredential:
    fields: dict[str, Any] = {
        "host_kind": host_kind,
        "api_base_url": base,
        "token": TOKEN,
        "token_user_id": "4021",
    }
    fields.update(over)
    return VcsCredential(**fields)


def _injected(credential: VcsCredential, recorder: Recorder) -> Any:
    client = httpx.AsyncClient(transport=httpx.MockTransport(recorder))
    return adapter_for(credential, http_client=client)


MARKER = "<!-- bomlens-portal:sca-comment -->"


@pytest.mark.parametrize("source", ["connection", "app_installation"])
async def test_a_planted_github_comment_is_not_ours_on_a_connection(source: str) -> None:
    planted = {"id": 11, "body": MARKER + " planted", "user": {"id": 999, "login": "mallory"}}
    recorder = Recorder([(200, [planted]), (201, {"id": 12, "html_url": "https://x/12"})])
    adapter = _injected(_connection("github", GH_BASE, source=source), recorder)
    result = await adapter.upsert_change_note(
        repo_full_name="acme/widgets", number=7, body=MARKER + " ours", marker=MARKER
    )
    assert result.status == "posted"
    assert [c.method for c in recorder.calls] == ["GET", "POST"]


async def test_our_own_github_comment_is_updated_on_a_connection() -> None:
    ours = {"id": 11, "body": MARKER + " old", "user": {"id": 4021, "login": "probe-owner"}}
    recorder = Recorder([(200, [ours]), (200, {"id": 11, "html_url": "https://x/11"})])
    adapter = _injected(_connection("github", GH_BASE), recorder)
    result = await adapter.upsert_change_note(
        repo_full_name="acme/widgets", number=7, body=MARKER + " new", marker=MARKER
    )
    assert result.status == "updated"
    assert [c.method for c in recorder.calls] == ["GET", "PATCH"]


async def test_without_a_known_account_no_comment_is_ours() -> None:
    ours = {"id": 11, "body": MARKER + " old", "user": {"id": 4021}}
    recorder = Recorder([(200, [ours]), (201, {"id": 12})])
    adapter = _injected(_connection("github", GH_BASE, token_user_id=None), recorder)
    result = await adapter.upsert_change_note(
        repo_full_name="acme/widgets", number=7, body=MARKER, marker=MARKER
    )
    assert result.status == "posted"


async def test_the_deployment_default_keeps_the_marker_rule() -> None:
    planted = {"id": 11, "body": MARKER + " planted", "user": {"id": 999}}
    recorder = Recorder([(200, [planted]), (200, {"id": 11})])
    adapter = _injected(_connection("github", GH_BASE, source="deployment_default"), recorder)
    result = await adapter.upsert_change_note(
        repo_full_name="acme/widgets", number=7, body=MARKER, marker=MARKER
    )
    assert result.status == "updated"


@pytest.mark.parametrize(("author_id", "verbs"), [(999, ["GET", "POST"]), (4021, ["GET", "PUT"])])
async def test_a_gitlab_note_is_ours_only_by_author(author_id: int, verbs: list[str]) -> None:
    note = {"id": 31, "body": "x " + MARKER, "author": {"id": author_id}}
    recorder = Recorder([(200, [note]), (200 if author_id == 4021 else 201, {"id": 31})])
    adapter = _injected(_connection("gitlab", GL_BASE), recorder)
    await adapter.upsert_change_note(
        repo_full_name="osp/gate-probe", number=3, body=MARKER, marker=MARKER
    )
    assert [c.method for c in recorder.calls] == verbs


@pytest.mark.parametrize(
    ("host_kind", "base", "repo"),
    [
        ("github", GH_BASE, "acme/widgets/extra"),
        ("github", GH_BASE, "../widgets"),
        ("github", GH_BASE, "acme/widgets?x=1"),
        ("gitlab", GL_BASE, "solo"),
        ("gitlab", GL_BASE, "osp/../admin"),
    ],
)
async def test_change_notes_refuse_a_bad_repository_before_any_request(
    host_kind: str, base: str, repo: str
) -> None:
    recorder = Recorder([])
    adapter = _injected(_connection(host_kind, base, source="deployment_default"), recorder)
    with pytest.raises(VcsInputError):
        await adapter.upsert_change_note(repo_full_name=repo, number=1, body="b", marker=MARKER)
    if host_kind == "github":
        with pytest.raises(VcsInputError):
            await adapter._find_existing_comment(repo_full_name=repo, pr_number=1, marker=MARKER)
        with pytest.raises(VcsInputError):
            await adapter._create_comment(repo_full_name=repo, pr_number=1, body="b")
        with pytest.raises(VcsInputError):
            await adapter._update_comment(repo_full_name=repo, comment_id=1, body="b")
    else:
        with pytest.raises(VcsInputError):
            await adapter._find_existing_note(repo_full_name=repo, mr_iid=1, marker=MARKER)
        with pytest.raises(VcsInputError):
            await adapter._create_note(repo_full_name=repo, mr_iid=1, body="b")
        with pytest.raises(VcsInputError):
            await adapter._update_note(repo_full_name=repo, mr_iid=1, note_id=1, body="b")
    assert recorder.calls == []


LEAKY = f"connect failed for https://u:{TOKEN}@gitlab.example.com/secret-path"


@pytest.mark.parametrize("host_kind", ["github", "gitlab"])
@pytest.mark.parametrize("step", [0, 1, 2])
async def test_connection_note_errors_name_only_the_class(
    host_kind: str, step: int, caplog: pytest.LogCaptureFixture
) -> None:
    """Listing, creating and updating a note, each failing in transport."""
    caplog.set_level(logging.DEBUG)
    base = GH_BASE if host_kind == "github" else GL_BASE
    repo = "acme/widgets"
    user_key = "user" if host_kind == "github" else "author"
    ours = {"id": 5, "body": MARKER, user_key: {"id": 4021}}
    scripts = [
        [httpx.ConnectError(LEAKY)],
        [(200, []), httpx.ConnectError(LEAKY)],
        [(200, [ours]), httpx.ConnectError(LEAKY)],
    ]
    adapter = _injected(_connection(host_kind, base), Recorder(scripts[step]))
    with capture_logs() as logs, pytest.raises(VcsBadGateway) as caught:
        await adapter.upsert_change_note(repo_full_name=repo, number=2, body=MARKER, marker=MARKER)
    text = f"{caught.value!r} {caught.value}"
    assert text.endswith("ConnectError"), text
    for secret in (TOKEN, "secret-path"):
        assert secret not in text
        assert secret not in json.dumps(logs, default=str)
        assert secret not in caplog.text


@pytest.mark.parametrize("host_kind", ["github", "gitlab"])
async def test_connection_status_errors_name_only_the_class(host_kind: str) -> None:
    base = GH_BASE if host_kind == "github" else GL_BASE
    adapter = _injected(_connection(host_kind, base), Recorder([httpx.ConnectError(LEAKY)] * 2))
    with pytest.raises(VcsBadGateway) as posted:
        await adapter.post_commit_status(
            repo_full_name="acme/widgets", sha=SHA, state="success", name="ci", pipeline_id=9
        )
    with pytest.raises(VcsBadGateway) as listed:
        await adapter.list_commit_statuses(repo_full_name="acme/widgets", sha=SHA)
    for caught in (posted, listed):
        assert TOKEN not in str(caught.value) and "secret-path" not in str(caught.value)
        assert str(caught.value).endswith("ConnectError")


async def test_the_deployment_default_keeps_the_transport_text() -> None:
    adapter = _injected(
        _connection("github", GH_BASE, source="deployment_default"),
        Recorder([httpx.ConnectError("boom at the host")]),
    )
    with pytest.raises(VcsBadGateway, match="github get-comments failed: boom at the host"):
        await adapter.upsert_change_note(repo_full_name="a/b", number=1, body="b", marker=MARKER)
