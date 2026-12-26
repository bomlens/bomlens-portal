# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/lib/public_url.sh agrees with the backend's CORS rule.

install.sh offered http://localhost, wrote it to .env and started a production
backend that refuses http:// origins, which docker then restarted for ever.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core.config import validate_cors_origins

REPO_ROOT = Path(__file__).resolve().parents[4]
SCRIPT = REPO_ROOT / "scripts" / "lib" / "public_url.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not installed")


def _call(cwd: Path, *argv: str, app_env: str = "") -> str:
    assert BASH is not None
    done = subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, "-c", f'set -euo pipefail; source "{SCRIPT}"; "$@"', "bash", *argv],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin", "APP_ENV": app_env},
    )
    return done.stdout.rstrip("\n")


@pytest.mark.parametrize("env", ["prod", "dev", "staging"])
@pytest.mark.parametrize(
    "value",
    [
        "https://oss.example.com",
        "http://oss.example.com",
        "http://localhost",
        "https://oss.example.com,http://other.example.com",
        "https://oss.example.com, http://other.example.com",
        "https://a.example.com,https://b.example.com",
        "*",
    ],
)
def test_the_installer_refuses_what_the_backend_refuses(
    tmp_path: Path, env: str, value: str
) -> None:
    origins = [o.strip() for o in value.split(",") if o.strip()]
    try:
        validate_cors_origins(origins, env=env)
        refused = False
    except RuntimeError:
        refused = True
    assert bool(_call(tmp_path, "public_url_error", value, env)) is refused


def test_the_error_says_what_to_use(tmp_path: Path) -> None:
    message = _call(tmp_path, "public_url_error", "http://oss.example.com", "prod")
    assert "must start with https://" in message
    assert "http://oss.example.com" in message


@pytest.mark.parametrize("current", ["", "http://localhost", "http://localhost:5173"])
def test_the_production_default_is_one_the_backend_accepts(tmp_path: Path, current: str) -> None:
    url = _call(tmp_path, "default_public_url", current, "prod")
    assert url == "https://localhost"
    validate_cors_origins([url], env="prod")


def test_the_template_origin_is_one_of_those_defaults() -> None:
    """The value a fresh .env starts from must be one the installer replaces."""
    lines = (REPO_ROOT / ".env.example").read_text().splitlines()
    assert "CORS_ALLOWED_ORIGINS=http://localhost:5173" in lines


def test_an_operators_own_value_and_the_development_default_stay(tmp_path: Path) -> None:
    own = "http://portal.example.com"
    assert _call(tmp_path, "default_public_url", own, "prod") == own
    dev = "http://localhost:5173"
    assert _call(tmp_path, "default_public_url", dev, "dev") == dev
    assert _call(tmp_path, "default_public_url", "", "dev") == "http://localhost"


def test_the_app_env_comes_from_the_shell_then_dot_env_then_the_compose_file(
    tmp_path: Path,
) -> None:
    for name, default in (("docker-compose.yml", "prod"), ("docker-compose.dev.yml", "dev")):
        shutil.copy(REPO_ROOT / name, tmp_path / "docker-compose.yml")
        (tmp_path / ".env").write_text("APP_ENV=\n")
        assert _call(tmp_path, "effective_app_env") == default
    (tmp_path / ".env").write_text("APP_ENV=staging\n")
    assert _call(tmp_path, "effective_app_env") == "staging"
    assert _call(tmp_path, "effective_app_env", app_env="PROD") == "prod"


@pytest.mark.parametrize("where", ["shell", "dot-env"])
def test_app_env_comes_from_the_compose_files_in_use(tmp_path: Path, where: str) -> None:
    for name in ("docker-compose.yml", "docker-compose.dev.yml"):
        shutil.copy(REPO_ROOT / name, tmp_path)
    for files, expected in (
        ("docker-compose.dev.yml", "dev"),
        ("docker-compose.yml:docker-compose.dev.yml", "dev"),
        ("docker-compose.yml", "prod"),
    ):
        line = f"COMPOSE_FILE={files}\n" if where == "dot-env" else ""
        (tmp_path / ".env").write_text(f"APP_ENV=\n{line}")
        shell = {"COMPOSE_FILE": files} if where == "shell" else {}
        done = _network_step(tmp_path, "http://localhost:5173", keep=True, **shell)
        assert done.returncode == (1 if expected == "prod" else 0), (files, done.stderr)


def _network_step(
    tmp_path: Path, install_host: str | None, *, keep: bool = False, **shell: str
) -> subprocess.CompletedProcess[str]:
    """install.sh's own "Network configuration" step, in a scratch directory."""
    text = (REPO_ROOT / "scripts" / "install.sh").read_text()
    step = text[text.index('title "Network configuration"') : text.index("# 3b. AUTO_MIGRATE")]
    helpers = "\n".join(
        line for line in text.splitlines() if line.startswith(("ok() ", "fail() ", "note() "))
    )
    script = (
        'set -euo pipefail; GREEN= RED= RESET= NO_PROMPT=1; title() { :; }\n'
        f'ROOT_DIR="{REPO_ROOT}"\n{helpers}\n{step}'
    )
    if not keep:
        shutil.copy(REPO_ROOT / "docker-compose.yml", tmp_path)
        shutil.copy(REPO_ROOT / ".env.example", tmp_path / ".env")
    env = {"PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin", **shell}
    if install_host is not None:
        env["INSTALL_HOST"] = install_host
    assert BASH is not None
    return subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True, check=False
    )


def test_install_stops_on_an_http_url_and_leaves_dot_env_alone(tmp_path: Path) -> None:
    done = _network_step(tmp_path, "http://oss.example.com")
    assert done.returncode == 1
    assert "must start with https://" in done.stderr
    assert "INSTALL_HOST=https://" in done.stderr
    assert (tmp_path / ".env").read_text() == (REPO_ROOT / ".env.example").read_text()


def test_install_without_a_url_writes_one_the_backend_accepts(tmp_path: Path) -> None:
    done = _network_step(tmp_path, None)
    assert done.returncode == 0, done.stderr
    lines = (tmp_path / ".env").read_text().splitlines()
    assert "CORS_ALLOWED_ORIGINS=https://localhost" in lines
    assert "DOMAIN=localhost" in lines
    # admin@localhost is not an address Let's Encrypt would take.
    assert "TLS_EMAIL=" in lines


def test_install_still_asks_lets_encrypt_for_a_real_domain(tmp_path: Path) -> None:
    done = _network_step(tmp_path, "https://oss.example.com")
    assert done.returncode == 0, done.stderr
    assert "TLS_EMAIL=admin@oss.example.com" in (tmp_path / ".env").read_text().splitlines()


def test_install_checks_the_url_before_it_pulls_anything() -> None:
    text = (REPO_ROOT / "scripts" / "install.sh").read_text()
    assert text.index('title "Network configuration"') < text.index('"${COMPOSE_ARGS[@]}" pull')
