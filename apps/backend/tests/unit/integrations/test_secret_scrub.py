"""Credential shapes ``scrub_secrets`` must redact, and text it must leave alone.

The shared scrubber guards cdxgen's failure message, the scan log stream and
BomLens step details. The broader shape matrix lives in
``tests/unit/tasks/test_scan_log_persist.py``; this file pins the shapes a
security review of the BomLens detail path found missing: token-only URL
userinfo, quoted and whitespace-separated key assignments, and well-known
token prefixes with no key beside them.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

import pytest

from integrations._secret_scrub import scrub_secrets, scrubbed_head, scrubbed_tail

_MAVEN = Path(__file__).resolve().parents[2] / "fixtures" / "maven_settings"


@pytest.mark.parametrize(
    ("raw", "expected", "secret"),
    [
        # (a) userinfo with no colon: a token alone before the host.
        (
            "fatal: could not read https://oauth2tokenvalue123@gitlab.example.com/g/r.git",
            "fatal: could not read https://***@gitlab.example.com/g/r.git",
            "oauth2tokenvalue123",
        ),
        (
            "https://user:pass@host/x",
            "https://***@host/x",
            "pass",
        ),
        # (b) a key in quotes, as JSON writes it.
        ('{"password": "s3cr3t"}', '{"password": "***"}', "s3cr3t"),
        ("{'secret':'tops3cret'}", "{'secret':'***'}", "tops3cret"),
        ('{"api_key": "k3yvalue99"}', '{"api_key": "***"}', "k3yvalue99"),
        ('{"_authToken":"npmauth77"}', '{"_authToken":"***"}', "npmauth77"),
        # (b) a quoted value after plain whitespace, as a Gradle DSL writes it.
        (
            'credentials { username "ci"; password "hunter2secret" }',
            'credentials { username "ci"; password "***" }',
            "hunter2secret",
        ),
        ("password 'hunter2secret'", "password '***'", "hunter2secret"),
        # A command option and its value, on a line and in a printed list.
        ("tool --password hunter2secret -v", "tool --password *** -v", "hunter2secret"),
        ("tool --api-key hunter2secret", "tool --api-key ***", "hunter2secret"),
        (
            "['tool', '--access-token', 'hunter2secret', '-v']",
            "['tool', '--access-token', '***', '-v']",
            "hunter2secret",
        ),
    ],
)
def test_a_credential_is_redacted(raw: str, expected: str, secret: str) -> None:
    out = scrub_secrets(raw)
    assert secret not in out
    assert out == expected


#: (c) Tokens known by their prefix, with no key beside them. Prefix and body
#: are kept apart in the source, and joined only when the test runs, so the
#: file holds nothing a secret scanner reads as a live token.
PREFIXED_TOKENS = [
    ("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
    ("gho_", "Z9y8X7w6V5u4T3s2R1q0P9o8"),
    ("github_pat_", "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz"),
    ("glpat-", "Ab12Cd34Ef56Gh78Ij90"),
    ("AKIA", "IOSFODNN7EXAMPLE"),
    ("tos_", "abcdefgh_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"),
    ("xoxb-", "1234567890-abcdefghijklmn"),
    ("xoxp-", "1234567890-abcdefghijklmn"),
    ("npm_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
]


@pytest.mark.parametrize(("prefix", "body"), PREFIXED_TOKENS, ids=[p for p, _ in PREFIXED_TOKENS])
def test_a_token_known_by_its_prefix_is_redacted(prefix: str, body: str) -> None:
    out = scrub_secrets(f"registry said {prefix}{body} and stopped")
    assert body not in out
    assert out == f"registry said {prefix}*** and stopped"


@pytest.mark.parametrize(
    "clean",
    [
        "steps that failed: gradle-dependencies",
        "manifests found: build.gradle; steps that failed: gradle-dependencies",
        "https://repo.maven.apache.org/maven2",
        "GET https://registry.npmjs.org/@scope/pkg 404",
        "pkg:npm/lodash@4.17.21",
        "docker://alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1",
        "git@github.com:org/repo.git",
        "npm_config_cache=/tmp/npm",
        "the password reset failed",
        '"license": "MIT"',
    ],
)
def test_ordinary_text_is_left_alone(clean: str) -> None:
    assert scrub_secrets(clean) == clean


@pytest.mark.parametrize(
    ("raw", "expected", "secret"),
    [
        # A Docker config file's auth entry (base64 of user:password).
        (
            '{"auths": {"registry.example": {"auth": "Ym90Omh1bnRlcjI="}}}',
            '{"auths": {"registry.example": {"auth": "***"}}}',
            "Ym90Omh1bnRlcjI=",
        ),
        # JSON quoted inside a string: the quotes are escaped.
        ('{\\"password\\":\\"hunter2\\"}', '{\\"password\\":\\"***\\"}', "hunter2"),
        ("body={\\'token\\': \\'tok-91c2\\'}", "body={\\'token\\': \\'***\\'}", "tok-91c2"),
        # A percent-encoded URL with credentials, hidden in the decoded copy.
        (
            "GET https%3A%2F%2Fbot%3Ahunter2%40registry.example%2Fv2%2F failed",
            "GET https://***@registry.example/v2/ failed",
            "hunter2",
        ),
        # A proxy written with no scheme.
        (
            "proxy user:pw-77a1@10.0.0.1:3128 refused",
            "proxy ***@10.0.0.1:3128 refused",
            "pw-77a1",
        ),
        (
            "HTTPS_PROXY=user:pw-77a1@proxy.example:3128",
            "HTTPS_PROXY=***@proxy.example:3128",
            "pw-77a1",
        ),
    ],
    ids=[
        "docker-config-auth",
        "escaped-json",
        "escaped-single",
        "percent-encoded",
        "proxy",
        "proxy-env",
    ],
)
def test_a_credential_in_another_spelling_is_redacted(raw: str, expected: str, secret: str) -> None:
    out = scrub_secrets(raw)
    assert out == expected
    assert secret not in out


@pytest.mark.parametrize(
    "clean",
    [
        '"author": "Jane Doe"',
        '"authors": ["a", "b"]',
        "authority: registry.example",
        "alpine:3.19@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1",
        "at 12:30 on host-1",
        "contact: ops@example.com",
        "coverage 100% of 40%",
        "path a%2Fb has no URL in it",
    ],
)
def test_lookalikes_of_the_new_spellings_are_left_alone(clean: str) -> None:
    assert scrub_secrets(clean) == clean


# --------------------------------------------------------------------------
# Maven errors about its settings files that no ``settings.xml`` header marks.
# Recorded, see ``fixtures/maven_settings/README.md``.
# --------------------------------------------------------------------------

_VALUE = re.compile("Zx9q|Key7|Wv2|Tst|ab3D|cd9")


def _recorded(name: str) -> list[str]:
    return (_MAVEN / name).read_text(encoding="utf-8").splitlines()


def test_no_part_of_a_value_survives_in_the_recorded_errors() -> None:
    lines = _recorded("other_errors.txt")
    assert len(lines) == 66
    for line in lines:
        assert _VALUE.search(line), line
        out = scrub_secrets(line)
        assert not _VALUE.search(out), out
        assert "***" in out
        # A second pass, as the log and the error message each make one.
        assert scrub_secrets(out) == out


def test_a_recorded_error_is_hidden_wherever_it_is_cut() -> None:
    for line in _recorded("other_errors.txt"):
        first = _VALUE.search(line)
        assert first is not None
        for end in range(first.start() + 4, len(line)):
            assert not _VALUE.search(scrub_secrets(line[:end])), line[:end]


def test_what_helps_to_find_the_error_stays() -> None:
    hidden = {scrub_secrets(line) for line in _recorded("other_errors.txt")}
    assert "[FATAL] Non-parseable toolchains /c/t-amp.xml: ***  @ line 5, column 30" in hidden
    assert (
        "[DEBUG] Failed to decrypt password for server private: "
        "org.sonatype.plexus.components.sec.dispatcher.SecDispatcherException: "
        "org.codehaus.plexus.util.xml.pull.XmlPullParserException: ***"
    ) in hidden
    assert "[WARNING] [stderr] [Fatal Error] :2:25: ***" in hidden
    assert (
        "[WARNING] Unrecognised tag: 'token' (position: START_TAG seen *** @6:14)"
        "  @ /w/s-comment.xml, line 6, column 14"
    ) in hidden


def test_a_missing_master_password_file_is_still_named() -> None:
    line = (
        "[DEBUG] Failed to decrypt password for server private: "
        "org.sonatype.plexus.components.sec.dispatcher.SecDispatcherException: "
        "java.io.FileNotFoundException: /m2/settings-security.xml (No such file or directory)"
    )
    assert scrub_secrets(line) == line


def test_a_broken_pom_keeps_its_diagnosis() -> None:
    lines = _recorded("pom_errors.txt")
    assert len(lines) == 17
    for line in lines:
        assert scrub_secrets(line) == line
    for line in (
        "[ERROR] Malformed POM /p/pom.xml: Unrecognised tag: 'nam' (position: START_TAG seen "
        "...</version>\\n  <nam>... @5:8)  @ /p/pom.xml, line 5, column 8",
        "[Fatal Error] pom.xml:3:7: The entity \"nbsp\" was referenced, but not declared.",
        "[Fatal Error] lib-1.0.pom:3:7: The entity \"nbsp\" was referenced, but not declared.",
    ):
        assert scrub_secrets(line) == line


@pytest.mark.parametrize(
    "unit",
    ["XmlPullParserException: ", "a.bException: ", "[Fatal Error] :1:1: ", "not TEXT (position: ",
     "Unrecognised tag: '", "Unknown attribute 'a' (position: START_TAG seen "],
)
def test_repeated_parser_words_stay_cheap(unit: str) -> None:
    payload = unit * (200_000 // len(unit))
    start = time.perf_counter()
    scrub_secrets(payload)
    assert time.perf_counter() - start < 2


def test_output_is_redacted_before_it_is_cut() -> None:
    url = "https://bot:hunter2secret@registry.example/v2/"
    # The cut falls inside the credential on either side.
    for limit in range(10, 40):
        assert "hunter" not in scrubbed_head(f"GET {url}", limit)
        assert "secret" not in scrubbed_tail(f"GET {url}", limit)
    assert scrubbed_head("a\nb\nc", 3) == "a\nb"
    assert scrubbed_tail("a\nb\nc", 3) == "b\nc"
    # Not only the last line, and a window that starts inside a value.
    assert "hunter" not in scrubbed_head("Cookie: hunter2\nmore", 100)
    long = "password=" + "hunter2" * 20_000 + "\nend of output"
    assert scrubbed_tail(long, 1000) == "end of output"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("['--password','pw-77a1']", "['--password','***']"),
        ("['--password', 'pw 77a1 end', '-v']", "['--password', '***', '-v']"),
        ("""['--password', "pw'77a1"]""", """['--password', "***"]"""),
        ('run --token "pw 77a1" --out x', 'run --token "***" --out x'),
        ("run --password pw-77a1 --out x", "run --password *** --out x"),
    ],
)
def test_an_option_value_is_hidden_up_to_its_end(raw: str, expected: str) -> None:
    assert scrub_secrets(raw) == expected
