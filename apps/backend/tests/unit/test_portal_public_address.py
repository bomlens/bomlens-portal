# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Where links in mails and the return from sign-in point.

docker-compose.yml and the chart passed no address, so a reset mail from a
production install linked to the Vite dev server on the reader's own machine.
"""

from __future__ import annotations

import hashlib

import pytest

from core import config
from scripts import check_config
from services.password_reset_service import _build_reset_url

_KEYS = (
    "APP_ENV",
    "DOMAIN",
    "PORTAL_PUBLIC_URL",
    "PASSWORD_RESET_BASE_URL",
    "OAUTH_LOGIN_REDIRECT_DEFAULT",
    "OAUTH_LOGIN_REDIRECT_FAILURE",
)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("SECRET_KEY", hashlib.sha256(b"one").hexdigest())
    monkeypatch.setenv("API_KEY_HMAC_SECRET", hashlib.sha256(b"two").hexdigest())
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://portal.example")


@pytest.mark.parametrize(
    ("env", "base"),
    [
        ({"DOMAIN": "portal.example"}, "https://portal.example"),
        ({"DOMAIN": "localhost:8443"}, "https://localhost:8443"),
        (
            {"DOMAIN": "portal.example", "PORTAL_PUBLIC_URL": "https://sca.example/portal/"},
            "https://sca.example/portal",
        ),
        # Not addresses: the next source is used rather than half of one.
        (
            {"DOMAIN": "portal.example", "PORTAL_PUBLIC_URL": "https://u:p@sca.example"},
            "https://portal.example",
        ),
        ({"DOMAIN": "portal.example", "PORTAL_PUBLIC_URL": "sca.example"}, "https://portal.example"),
        (
            {"DOMAIN": "portal.example", "PORTAL_PUBLIC_URL": "https://[bad"},
            "https://portal.example",
        ),
        ({"DOMAIN": "portal.example/x"}, "http://localhost:5173"),
        ({"DOMAIN": "user@portal.example"}, "http://localhost:5173"),
        # What compose passes for keys .env leaves out.
        (dict.fromkeys(_KEYS[1:], ""), "http://localhost:5173"),
        ({}, "http://localhost:5173"),
    ],
)
def test_empty_settings_take_the_installation_address(
    env: dict[str, str], base: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert _build_reset_url("tok") == f"{base}/reset-password#token=tok"
    assert config.oauth_login_redirect_default() == base
    assert config.oauth_login_redirect_failure() == f"{base}/login"


def test_a_setting_of_its_own_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOMAIN", "portal.example")
    monkeypatch.setenv("PASSWORD_RESET_BASE_URL", "https://mail.example/")
    monkeypatch.setenv("OAUTH_LOGIN_REDIRECT_DEFAULT", "https://sso.example/home")
    monkeypatch.setenv("OAUTH_LOGIN_REDIRECT_FAILURE", "https://sso.example/failed")
    assert config.password_reset_base_url() == "https://mail.example"
    assert config.oauth_login_redirect_default() == "https://sso.example/home"
    assert config.oauth_login_redirect_failure() == "https://sso.example/failed"


@pytest.mark.parametrize("quiet", [True, False])
def test_an_unknown_address_warns_and_does_not_stop_the_start(
    quiet: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("APP_ENV", "prod")
    assert check_config.run(quiet=quiet) == 0
    warned = capsys.readouterr().err
    assert "warning" in warned and "PASSWORD_RESET_BASE_URL" in warned and "DOMAIN" in warned

    monkeypatch.setenv("DOMAIN", "portal.example")
    assert check_config.run(quiet=quiet) == 0
    assert capsys.readouterr().err == ""


def test_dev_is_not_warned(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "dev")
    assert config.public_address_warning() is None


def test_only_the_settings_left_empty_are_named(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "prod")
    monkeypatch.setenv("PASSWORD_RESET_BASE_URL", "https://portal.example")
    warning = config.public_address_warning()
    assert warning is not None
    assert "PASSWORD_RESET_BASE_URL" not in warning
    assert "OAUTH_LOGIN_REDIRECT_DEFAULT" in warning


@pytest.mark.parametrize(
    ("address", "said"),
    [
        ("https://portal.example/sca/", None),
        ("http://portal.example", "http://"),
        ("portal.example", "not used"),
        ("https://user@portal.example", "not used"),
        ("https://portal.example/?a=1", "not used"),
    ],
)
def test_an_address_that_is_not_https_is_reported(
    address: str,
    said: str | None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from services import portal_urls

    monkeypatch.setenv("APP_ENV", "prod")
    monkeypatch.setenv("DOMAIN", "portal.example")
    monkeypatch.setenv("PORTAL_PUBLIC_URL", address)
    warning = config.public_address_warning()
    assert check_config.run(quiet=True) == 0
    printed = capsys.readouterr().err
    # The links on a code host and this warning judge the address alike.
    assert (portal_urls._public_base() is None) == (said is not None)
    if said is None:
        assert (warning, printed) == (None, "")
        return
    assert warning is not None and said in warning and warning in printed
    assert "user" not in warning.replace("user name", "")
    monkeypatch.setenv("APP_ENV", "dev")
    assert config.public_address_warning() is None


@pytest.mark.parametrize(
    ("address", "warned"),
    [
        ("", False),
        ("https://portal.example/sca/", False),
        ("http://portal.example", False),
        ("mail.example", True),
        ("https://user@portal.example", True),
        ("https://portal.example/?a=1", True),
        ("https://portal.example/#start", True),
        ("https://portal.example/?", True),
        ("https://portal.example#", True),
        ("https://por\ttal.example", True),
    ],
)
def test_a_reset_address_that_cannot_start_a_link_is_reported(
    address: str,
    warned: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("APP_ENV", "prod")
    monkeypatch.setenv("DOMAIN", "portal.example")
    monkeypatch.setenv("PASSWORD_RESET_BASE_URL", address)
    assert check_config.run(quiet=True) == 0
    printed = capsys.readouterr().err
    assert ("PASSWORD_RESET_BASE_URL has to be" in printed) == warned
    assert bool(printed) == warned
    if not warned:
        return
    # The value itself may hold a password, so only the setting is named.
    assert address not in printed
    # An unusable portal address is still reported beside it.
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "portal.example")
    both = config.public_address_warning()
    assert both is not None and "PORTAL_PUBLIC_URL is not used" in both
    assert "PASSWORD_RESET_BASE_URL has to be" in both
    monkeypatch.setenv("APP_ENV", "dev")
    assert config.public_address_warning() is None


@pytest.mark.parametrize("issuer", ["", "https://login.example"])
def test_a_sign_in_provider_without_an_address_is_named(
    issuer: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Said before the upgrade: from then on such a sign-in is refused."""
    monkeypatch.setenv("APP_ENV", "prod")
    for key in _KEYS[3:]:
        monkeypatch.setenv(key, "https://portal.example")
    for name in ("GITHUB", "OIDC"):
        monkeypatch.setenv(f"{name}_CLIENT_ID", "an-id")
        monkeypatch.setenv(f"{name}_CLIENT_SECRET", "a-secret")
    monkeypatch.setenv("OIDC_ISSUER", issuer)
    assert check_config.run(quiet=True) == 0
    warned = capsys.readouterr().err
    assert "GitHub" in warned and "PORTAL_PUBLIC_URL" in warned and "Google" not in warned
    assert ("OIDC" in warned) == bool(issuer)
    monkeypatch.setenv("DOMAIN", "portal.example")
    assert config.public_address_warning() is None
