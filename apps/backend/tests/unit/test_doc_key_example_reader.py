# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The forms of a keyed example that once passed unread.

``tests/integration/test_docs_api_key_examples.py`` holds the guides to the
routes; these hold its reader, with no database.
"""

from __future__ import annotations

import pytest

from tests._doc_key_examples import Call, read_examples

_KEY = '"Authorization: Bearer ${TRUSTEDOSS_API_KEY}"'
_GOOD = f"curl -H {_KEY} https://portal.example.com/v1/scans/$ID"


def _read(*lines: str) -> tuple[list[tuple[str, str]], list[str]]:
    calls, unread = read_examples("\n".join(["```bash", *lines, "```"]))
    return [(call.method, call.path) for call in calls], unread


@pytest.mark.parametrize("host", ["$PORTAL", "${BASE}", "<your-domain>", "portal:8000", "..."])
def test_an_api_path_is_read_whatever_stands_for_the_host(host: str) -> None:
    calls, unread = _read(f"curl -H {_KEY} {host}/v1/projects", _GOOD)

    assert calls == [("GET", "/v1/projects"), ("GET", "/v1/scans/$ID")]
    assert unread == []


def test_a_url_of_its_own_is_never_swapped_for_a_neighbors() -> None:
    calls, _ = _read(f"curl -H {_KEY} https://portal.example.com/healthz", _GOOD)

    assert calls[0] == ("GET", "/healthz")


def test_a_command_without_a_url_borrows_a_line_that_is_no_command() -> None:
    calls, unread = _read(
        'set -- -X DELETE "${URL}/v1/scans/$ID"',
        f'curl -H {_KEY} "$@"',
    )

    assert calls == [("DELETE", "/v1/scans/$ID")]
    assert unread == []


@pytest.mark.parametrize("joint", [" && ", "; ", " || ", " | jq . | "])
def test_two_commands_on_one_line_are_two_calls(joint: str) -> None:
    calls, unread = _read(
        f"curl -H {_KEY} $P/v1/scans/1{joint}curl -X DELETE -H {_KEY} $P/v1/scans/2"
    )

    assert calls == [("GET", "/v1/scans/1"), ("DELETE", "/v1/scans/2")]
    assert unread == []


@pytest.mark.parametrize(
    "flag", ["-XDELETE", "-sSX DELETE", "-sSXDELETE", "--request=DELETE", "--request DELETE"]
)
def test_the_method_is_read_however_the_flag_is_written(flag: str) -> None:
    calls, _ = _read(f"curl {flag} -H {_KEY} $P/v1/scans/1")

    assert calls == [("DELETE", "/v1/scans/1")]


@pytest.mark.parametrize(
    "lines",
    [
        # held in a variable
        ('TOKEN="${TRUSTEDOSS_API_KEY}"', 'curl -H "Authorization: Bearer $TOKEN" $P/v1/x'),
        # written to a curl config file
        ('echo "header = \\"Authorization: Bearer tos_abcd1234_x\\"" > curl.cfg',),
        ('wget --header="Authorization: Bearer ${TRUSTEDOSS_API_KEY}" $P/v1/projects',),
        ('requests.get(url, headers={"Authorization": "Bearer " + TRUSTEDOSS_API_KEY})',),
        ('http GET $P/v1/projects "Authorization:Bearer tos_abcd1234_x"',),
        # an action input holding the key itself, not a secret
        ("api-key: tos_abcd1234_secretsecret x",),
    ],
)
def test_a_key_no_curl_command_takes_is_reported(lines: tuple[str, ...]) -> None:
    _, unread = _read(*lines)

    assert len(unread) == 1, unread


def test_a_key_in_an_inline_wget_is_reported() -> None:
    _, unread = read_examples('Run `wget --header="$TRUSTEDOSS_API_KEY" $P/v1/projects`.')

    assert len(unread) == 1


def test_a_keyed_command_with_no_url_anywhere_is_reported() -> None:
    _, unread = _read(f'curl -H {_KEY} "$URL"')

    assert len(unread) == 1


@pytest.mark.parametrize(
    "line",
    [
        "  api-key: ${{ secrets.TRUSTEDOSS_API_KEY }}",
        "  TRUSTEDOSS_API_KEY: ${{ secrets.TRUSTEDOSS_API_KEY }}",
        "# TRUSTEDOSS_API_KEY is a masked variable",
        "tos_a1b2c3d4_eaff8b91d36c5e0a2f1c4d7e8a9b0c2d",
    ],
)
def test_lines_that_call_nothing_are_let_through(line: str) -> None:
    assert _read(line) == ([], [])


def test_a_url_in_the_payload_is_not_the_url_called() -> None:
    calls, _ = _read(
        f'curl -H {_KEY} $P/v1/projects -d \'{{"git_url": "https://example.com/a.git"}}\''
    )

    assert calls == [("POST", "/v1/projects")]


def test_a_call_carries_the_command_it_came_from() -> None:
    calls, _ = read_examples(f"```bash\n{_GOOD}\n```")

    assert calls == [Call("GET", "/v1/scans/$ID", _GOOD)]


@pytest.mark.parametrize(
    "key", ["Bearer tos_…", "Bearer tos_<…>", "Bearer tos_xxx", "Bearer tos_", "<API_KEY>",
            "<your-api-key>"]
)
def test_a_placeholder_key_counts_as_a_key(key: str) -> None:
    calls, unread = _read(f'curl -H "Authorization: {key}" $P/v1/projects')

    assert calls == [("GET", "/v1/projects")]
    assert unread == []


def test_an_id_placeholder_is_not_a_key() -> None:
    assert _read("curl $P/v1/api-keys/<api-key-id>") == ([], [])


@pytest.mark.parametrize("key", ["tos_<prefix>_<secret>", "tos_…", "<API_KEY>"])
def test_a_header_shown_alone_is_let_through(key: str) -> None:
    assert _read(f"Authorization: Bearer {key}") == ([], [])


@pytest.mark.parametrize(
    "request_line",
    ["GET /v1/projects/x/sbom", "GET https://portal.example.com/v1/projects/x/sbom HTTP/1.1"],
)
def test_a_header_under_a_request_line_checks_that_request(request_line: str) -> None:
    calls, unread = _read(request_line, "Authorization: Bearer tos_…")

    assert calls == [("GET", "/v1/projects/x/sbom")]
    assert unread == []


def test_a_header_beside_a_path_with_no_method_is_reported() -> None:
    _, unread = _read("/v1/projects/x/sbom", "Authorization: Bearer tos_…")

    assert len(unread) == 1


@pytest.mark.parametrize("flag", ['-X "$METHOD"', "-X $METHOD", "-X delete", "--request=$M"])
def test_a_method_that_cannot_be_read_is_reported(flag: str) -> None:
    calls, unread = _read(f"curl {flag} -H {_KEY} $P/v1/scans/1")

    assert calls == []
    assert len(unread) == 1
