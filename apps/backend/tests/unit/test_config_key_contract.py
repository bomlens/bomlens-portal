"""
Configuration key contract: the settings the code reads, the template operators
copy, and the reference they read are held to the same list.

Why this file exists: an env key is declared in one place and consumed in
another, and nothing connected them. Auditing the three sides by hand found 35
keys the backend read that appeared in neither `.env.example` nor the reference
page, one key in the template that nothing had read since the script that used
it was deleted, and a section describing an overlay file that no longer exists.
None of that failed anything, because a key that is read but undeclared behaves
exactly like a key with a good default until an operator needs to change it.

The extraction is the part worth reviewing. Matching `os.getenv("K")` alone
undercounts badly: the settings module wraps its reads in typed helpers, so
`_int_env("SCAN_LOG_LINE_MAX_LEN", 4096)` looks like an ordinary call. This
walks the syntax tree instead and discovers the helpers rather than listing
them, by finding functions that pass their own first parameter into a direct
read. A helper added later is picked up without touching this file.

Two shapes cannot be read off the tree, so both are declared here and each
declaration names the code that justifies it. A key assembled at runtime
(`f"VULN_SLA_DAYS_{severity.upper()}"`) has no literal to find, and a key
forwarded to a child process is passed through rather than read. Anything
outside those two lists must be visible on all the sides that claim it, and a
guard that quietly skipped either shape would report a clean run over exactly
the drift it was built to catch.

The second half of the file is about the step after declaration (#583). A key
in `.env.example` reaches a container only if `docker-compose.yml` names it in
that service's `environment`; compose does not read `env_file`. About forty
keys the backend reads were offered in the template and never passed, so
setting them did nothing. Every template key is now either passed or listed in
`NOT_PASSED_TO_CONTAINERS` with the reason it stays out, and each reason is
checked against the files it points at. Passing a key brings a second hazard:
`${KEY:-}` gives the container an empty string, not an unset variable, and
`os.getenv(KEY, default)` returns that empty string instead of the default.
So the value after `:-` must be the code's default, and a key with no default
in the code must be shown to treat an empty value as unset.
"""

from __future__ import annotations

import ast
import functools
import importlib
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
BACKEND_ROOT = REPO_ROOT / "apps" / "backend"
ENV_EXAMPLE = REPO_ROOT / ".env.example"
ENV_REFERENCE = REPO_ROOT / "docs-site" / "docs" / "reference" / "env-variables.md"
ENV_REFERENCE_KO = (
    REPO_ROOT
    / "docs-site/i18n/ko/docusaurus-plugin-content-docs/current"
    / "reference/env-variables.md"
)
CHART = REPO_ROOT / "charts" / "trustedoss"
COMPOSE_PROD = REPO_ROOT / "docker-compose.yml"
COMPOSE_DEV = REPO_ROOT / "docker-compose.dev.yml"

KEY_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")

# Keys whose names are assembled at runtime, so no literal exists to find.
# Each entry names the site that builds it.
DYNAMIC_KEY_PREFIXES = {
    # core/config.py: f"VULN_SLA_DAYS_{severity.upper()}" over the four
    # severities that carry an SLA. info / unknown deliberately have none.
    "VULN_SLA_DAYS_": ("CRITICAL", "HIGH", "MEDIUM", "LOW"),
    # core/config.py: f"SECURITY_FINDING_SLA_DAYS_{gate.upper()}_{sev.upper()}"
    # over the six security checks and the same four severities (unit 2a-12).
    "SECURITY_FINDING_SLA_DAYS_": tuple(
        f"{check.upper()}_{severity}"
        for check in ("secret_detection", "sast", "sca", "container", "iac", "dast")
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    ),
}

# Declared, deliberately unread. The reference page marks each of these
# "Read by: (none)" and says why, which is the review this list defers to.
# Shipping them in the template keeps a deployment's .env valid when the
# feature lands, so they are declarations rather than drift.
#
# JIRA_ENABLED / JIRA_URL / JIRA_TOKEN lived here as Phase B placeholders
# until #385 shipped ticket-status reads through a different mechanism
# (per-organization credentials stored via the admin API, not env vars), so
# they were removed from .env.example and the reference page rather than
# kept reserved for a shape the feature never took.
DECLARED_UNREAD: set[str] = set()

# Read by the backend, for people working on it. core.config refuses them
# outside APP_ENV=dev, so the operators' reference leaves them out.
DEVELOPMENT_ONLY = {"SCAN_LOAD_TEST_DELAY_ENABLED", "SCAN_LOAD_TEST_DELAY_SECONDS"}
# Set by the platform the container runs on. Not a setting: an operator who
# wrote one would only make the portal misjudge where it runs.
PLATFORM_KEYS = {"KUBERNETES_SERVICE_HOST"}


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------


def _is_direct_env_read(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Attribute):
        if func.attr == "getenv":
            return True
        is_environ = isinstance(func.value, ast.Attribute) and func.value.attr == "environ"
        if func.attr == "get" and is_environ:
            return True
    return isinstance(func, ast.Name) and func.id == "getenv"


def _helper_names(tree: ast.AST) -> set[str]:
    """Functions that forward their own first parameter into a read, directly or
    through another such function (``_deletion_env`` forwards to ``_int_env``)."""
    functions = [
        fn
        for fn in ast.walk(tree)
        if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef) and fn.args.args
    ]
    helpers: set[str] = set()
    grew = True
    while grew:
        grew = False
        for fn in functions:
            if fn.name in helpers:
                continue
            first_param = fn.args.args[0].arg
            for node in ast.walk(fn):
                if (
                    isinstance(node, ast.Call)
                    and (_is_direct_env_read(node) or _callee(node) in helpers)
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id == first_param
                ):
                    helpers.add(fn.name)
                    grew = True
                    break
    return helpers


def _callee(node: ast.Call) -> str:
    return node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")


# Cached: parsing and walking the whole backend takes seconds, and several
# tests below ask the same question once per key. Nothing mutates the results.
@functools.cache
def _source_trees() -> dict[Path, ast.AST]:
    trees: dict[Path, ast.AST] = {}
    for path in BACKEND_ROOT.rglob("*.py"):
        if ".venv" in path.parts or "tests" in path.parts:
            continue
        trees[path] = ast.parse(path.read_text())
    return trees


@functools.cache
def _keys_read_by_backend() -> dict[str, set[str]]:
    trees = _source_trees()
    helpers: set[str] = set()
    for tree in trees.values():
        helpers |= _helper_names(tree)

    read: dict[str, set[str]] = {}
    for path, tree in trees.items():
        where = str(path.relative_to(BACKEND_ROOT))
        for node in ast.walk(tree):
            key: str | None = None
            if isinstance(node, ast.Subscript):
                value = node.value
                if (
                    isinstance(value, ast.Attribute)
                    and value.attr == "environ"
                    and isinstance(node.slice, ast.Constant)
                    and isinstance(node.slice.value, str)
                ):
                    key = node.slice.value
            elif isinstance(node, ast.Call) and node.args:
                if _is_direct_env_read(node) or _callee(node) in helpers:
                    first = node.args[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        key = first.value
            if key and KEY_PATTERN.match(key):
                read.setdefault(key, set()).add(where)
    return read


def _keys_forwarded_to_subprocesses() -> set[str]:
    """Names in the subprocess passthrough allowlists: forwarded, never read."""
    forwarded: set[str] = set()
    for path, tree in _source_trees().items():
        if "_subprocess_env" not in path.name:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Set | ast.List | ast.Tuple):
                for element in node.elts:
                    if (
                        isinstance(element, ast.Constant)
                        and isinstance(element.value, str)
                        and KEY_PATTERN.match(element.value)
                    ):
                        forwarded.add(element.value)
    return forwarded


def _keys_in_env_example() -> set[str]:
    return set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]*)=", ENV_EXAMPLE.read_text(), re.M))


def _keys_in_reference(page: Path = ENV_REFERENCE) -> set[str]:
    """Every name in the first column, rows naming several included."""
    first_column = re.findall(r"^\|\s*(`[A-Z][^|]*)\|", page.read_text(), re.M)
    return {key for cell in first_column for key in re.findall(r"`([A-Z][A-Z0-9_]*)`", cell)}


def _keys_used_by_infrastructure() -> str:
    """Compose files, install scripts and chart templates, as raw text."""
    chunks = [path.read_text() for path in REPO_ROOT.glob("docker-compose*.yml")]
    for base in (REPO_ROOT / "scripts", REPO_ROOT / "charts"):
        if base.exists():
            chunks += [
                path.read_text()
                for path in base.rglob("*")
                if path.is_file() and path.suffix in {".sh", ".yaml", ".yml", ".tpl"}
            ]
    return "\n".join(chunks)


def _dynamic_keys() -> set[str]:
    return {
        f"{prefix}{suffix}"
        for prefix, suffixes in DYNAMIC_KEY_PREFIXES.items()
        for suffix in suffixes
    }


# ---------------------------------------------------------------------------
# The contract
# ---------------------------------------------------------------------------


def test_every_key_the_backend_reads_is_declared_for_operators() -> None:
    """A key with no entry is a setting only its author knows exists."""
    declared = _keys_in_env_example() | _keys_in_reference() | DEVELOPMENT_ONLY
    read = _keys_read_by_backend()
    undeclared = sorted(read.keys() - declared - PLATFORM_KEYS)
    detail = [f"{key} ({sorted(read[key])[0]})" for key in undeclared]
    assert undeclared == [], (
        "the backend reads these keys but neither .env.example nor the "
        f"reference page mentions them: {detail}"
    )


def test_the_template_offers_nothing_that_disappeared() -> None:
    """The other direction: a key nothing consumes is a promise that expired.

    EVAL_URL survived here for exactly this reason. The script that read it was
    deleted, so setting it did nothing, and the section around it still
    described an overlay file that is no longer in the repository.
    """
    live = set(_keys_read_by_backend()) | _keys_forwarded_to_subprocesses() | _dynamic_keys()
    infrastructure = _keys_used_by_infrastructure()
    orphans = sorted(
        key
        for key in _keys_in_env_example()
        if key not in live and key not in DECLARED_UNREAD and key not in infrastructure
    )
    assert orphans == [], (
        ".env.example offers these keys but nothing reads them, and they are "
        f"not declared as reserved: {orphans}"
    )


def test_the_reference_documents_nothing_that_disappeared() -> None:
    """Same rule for the page operators are pointed at."""
    live = set(_keys_read_by_backend()) | _keys_forwarded_to_subprocesses() | _dynamic_keys()
    infrastructure = _keys_used_by_infrastructure()
    orphans = sorted(
        key
        for key in _keys_in_reference()
        if key not in live and key not in DECLARED_UNREAD and key not in infrastructure
    )
    assert orphans == [], (
        "the reference page documents these keys but nothing reads them: " f"{orphans}"
    )


def test_reserved_keys_stay_reserved() -> None:
    """A reserved key that gains a reader must lose its exemption.

    Otherwise the exemption outlives the reason for it, and the reference page
    keeps telling operators the setting does nothing after it starts working.
    """
    read = _keys_read_by_backend()
    now_live = sorted(key for key in DECLARED_UNREAD if key in read)
    assert now_live == [], (
        "these keys are declared reserved but the backend now reads them; "
        f"drop them from DECLARED_UNREAD and document the real behaviour: {now_live}"
    )


def test_dynamic_key_families_are_still_assembled_where_they_claim() -> None:
    """The declared escape hatch has to keep pointing at real code.

    A family listed here is invisible to the tree walk, so if the code that
    builds it is deleted or renamed, the keys become undetectable orphans that
    every other test in this file would wave through.
    """
    sources = "\n".join(
        path.read_text()
        for path in BACKEND_ROOT.rglob("*.py")
        if ".venv" not in path.parts and "tests" not in path.parts
    )
    missing = sorted(prefix for prefix in DYNAMIC_KEY_PREFIXES if f'f"{prefix}' not in sources)
    assert missing == [], (
        "no runtime-assembled read remains for these declared key families; "
        f"remove the entry or fix the site that built them: {missing}"
    )


# ---------------------------------------------------------------------------
# Which template keys reach the containers (#583)
# ---------------------------------------------------------------------------

# Template keys docker-compose.yml deliberately keeps out of every service's
# environment, by reason. Each reason is checked below against the files it
# names, so an entry cannot outlive the fact that justified it.
#
#   compose   - read by compose itself (`${KEY}` substitution for an image tag,
#               a replica count, a host path), never by the backend.
#   image     - set in the image at build time (Dockerfile `ENV` / `ARG`). A
#               compose entry would shadow the image's value: `${KEY:-}` with
#               the key unset hands the process an empty string.
#   host      - read by a script under scripts/ that runs on the host and
#               reads .env itself, not by any container.
#   dsn-part  - an alternative to DATABASE_URL for deployments that cannot
#               template a DSN (the Cloud Run module). Compose passes
#               DATABASE_URL, which the code prefers when both are set.
#   owner-dsn - the schema owner's DSN. install.sh and upgrade.sh hand it to
#               the one-off migration container; a running service never sees
#               it, so a compromise of one cannot rewrite the audit trail.
#   dev-only  - passed by docker-compose.dev.yml and not by the production
#               file, on purpose.
NOT_PASSED_TO_CONTAINERS: dict[str, str] = {
    "CELERY_CONCURRENCY": "compose",
    "CELERY_DEFAULT_CONCURRENCY": "compose",
    "ENGINE_CONCURRENCY": "compose",
    "COSIGN_KEYS_HOST_PATH": "compose",
    "DOCKER_SOCKET_PROXY_IMAGE": "compose",
    "ENGINE_REGISTRY_CONFIG_HOST_PATH": "compose",
    "IMAGE_REGISTRY": "compose",
    "IMAGE_TAG": "compose",
    "LOG_MAX_FILE": "compose",
    "LOG_MAX_SIZE": "compose",
    "REGISTRY_CONFIG_HOST_PATH": "compose",
    "TLS_EMAIL": "compose",
    "TRAEFIK_LOG_LEVEL": "compose",
    "WORKER_CPU_LIMIT": "compose",
    "WORKER_DEFAULT_CPU_LIMIT": "compose",
    "WORKER_DEFAULT_QUEUES": "compose",
    "WORKER_DEFAULT_REPLICAS": "compose",
    "WORKER_REPLICAS": "compose",
    "WORKER_SCAN_QUEUES": "compose",
    "WORKER_BUILD_MEMORY_LIMIT": "compose",
    "WORKER_SECURITY_CHECK_MEMORY_LIMIT": "compose",
    "SECURITY_CHECK_PROXY_MAX_BODY_BYTES": "compose",
    "CDXGEN_VERSION": "image",
    "EXTRACTCODE_LIBARCHIVE_PATH": "image",
    "TYPECODE_LIBMAGIC_PATH": "image",
    "TRUSTEDOSS_VERSION": "image",
    "TRUSTEDOSS_COMMIT": "image",
    "TRUSTEDOSS_BUILT_AT": "image",
    "BACKUP_RETENTION_DAYS": "host",
    "BACKUP_OFFSITE_REMOTE": "host",
    "BACKUP_OFFSITE_MAX_AGE": "host",
    "DB_USER": "dsn-part",
    "DB_PASSWORD": "dsn-part",
    "DB_HOST": "dsn-part",
    "DB_PORT": "dsn-part",
    "DB_NAME": "dsn-part",
    "DATABASE_URL_OWNER": "owner-dsn",
    # The limiter's kill switch. The template says to leave it unset in
    # production; not passing it is what makes that hold for a stack whose
    # .env is a copy of the whole template.
    "RATELIMIT_DISABLED": "dev-only",
}

_NOT_PASSED_REASONS = frozenset({"compose", "image", "host", "dsn-part", "owner-dsn", "dev-only"})

# Anchor keys whose compose default differs from the code's on purpose.
DELIBERATE_COMPOSE_DEFAULTS: dict[str, str] = {
    "APP_ENV": "the production file runs as prod; the code defaults to dev",
    "CORS_ALLOWED_ORIGINS": "required, no fallback (CLAUDE.md rule 13); install.sh writes it",
    "SCAN_BOMLENS_NETWORK": "names the egress network this compose file declares",
    # Decided 2026-11: compose and the Helm chart run the BomLens engine by
    # default; the code and the demo stay on the in-process engine.
    "SCAN_ENGINE": "compose and Helm run the BomLens engine by default; the code does not",
    "SCAN_CONTAINER_ENGINE": "compose and Helm run the BomLens engine by default; code does not",
    "WORKER_BUILD_URL": "names the service of this file; the code has none to fall back to",
    "SCAN_WORKSPACE_MOUNT": "the workspace volume is mounted at /workspace here",
    # renamed_env's second argument is the old name, not a default: empty lets
    # the code fall back to TRUSCA_INSTANCE_ID, then read empty as 'default'.
    "BOMLENS_PORTAL_INSTANCE_ID": "empty lets the code fall back to the pre-0.27.0 name",
    # Decided: compose deployments run scancode by default; the code default
    # (and so Helm, which does not set it) stays off. .env.example and the
    # reference page say both.
    "SCANCODE_ENABLED": "compose runs scancode by default; the code and Helm default it off",
}


def _toolchain_cache_roots_default() -> str:
    from core import config

    return ",".join(config._DEFAULT_TOOLCHAIN_CACHE_ROOTS)


# Anchor keys whose code default is a constant rather than a literal at the
# read site, with the value the compose default must equal. An empty
# TOOLCHAIN_CACHE_ROOTS is not unset: it is an empty list, and the cache
# cleaner then reclaims nothing.
COMPOSE_DEFAULTS_FROM_CODE: dict[str, Callable[[], str]] = {
    "TOOLCHAIN_CACHE_ROOTS": _toolchain_cache_roots_default,
    "DISK_GUARD_EXTRA_PATHS": lambda: ",".join(_config("disk_guard_extra_paths")()),
    "JSONB_ROW_SIZE_LIMIT_BYTES": lambda: str(_config("jsonb_row_size_limit_bytes")()),
    "WEBHOOK_MAX_BODY_BYTES": lambda: str(_config("webhook_max_body_bytes")()),
}


def _config(accessor: str) -> Callable[[], Any]:
    def read() -> Any:
        from core import config

        return getattr(config, accessor)()

    return read


def _gate(accessor: str, *args: str) -> Callable[[], Any]:
    def read() -> Any:
        from services import policy_gate

        return getattr(policy_gate, accessor)(*args)

    return read


def _comment_token(provider: str) -> Callable[[], Any]:
    def read() -> Any:
        from api.v1 import policy_gate

        # post_pr_comment tests `if not github_token`, so "" and None take the
        # same path there; the resolver returns whichever it read.
        return policy_gate._resolve_comment_token(provider) or None

    return read


def _portal_url() -> Any:
    import uuid

    from api.v1 import policy_gate

    return policy_gate._project_view_url(uuid.UUID(int=0))


def _gitlab_api_base() -> Any:
    from services import sca_comment

    return sca_comment.gitlab_api_base()


def _gitlab_host_aliases() -> Any:
    from services import sca_comment

    return sca_comment.gitlab_host_aliases()


def _comment_repositories() -> Any:
    from services import comment_repositories

    return comment_repositories.comment_repositories()


def _registries() -> Any:
    from services import registry_allowlist

    return registry_allowlist.allowed_registries()


def _osori_path() -> Any:
    from services.license_osori import osori_catalog

    return osori_catalog.osori_snapshot_path()


def _crypto_keys() -> Any:
    from core import crypto

    return crypto.configured_keys()


def _sla_days(suffix: str) -> Callable[[], Any]:
    check, severity = suffix.rsplit("_", 1)

    def read() -> Any:
        from core import config

        return config.security_finding_sla_days(check.lower(), severity.lower())

    return read


def _demo_password() -> Any:
    from scripts import seed_demo

    return seed_demo._resolve_demo_password()


# Anchor keys passed as `${KEY:-}` whose read site has no default to compare
# with: the code that reads each, and a value it visibly reacts to. The test
# below shows an empty value gives the same outcome as an unset one.
EMPTY_READS_AS_UNSET: dict[str, tuple[Callable[[], Any], str]] = {
    "API_KEY_HMAC_SECRET": (_config("api_key_hmac_secret"), "h" * 40),
    "COSIGN_KEY_PATH": (_config("cosign_key_path"), "/keys/cosign.key"),
    "COSIGN_KEY_PASSWORD_ENCRYPTED": (_config("cosign_key_password_encrypted"), "ciphertext"),
    "COSIGN_PUBLIC_KEY_PATH": (_config("cosign_public_key_path"), "/keys/cosign.pub"),
    "DEMO_SUPER_ADMIN_PASSWORD": (_demo_password, "a-demo-password-long-enough"),
    "GATE_EPSS_THRESHOLD": (_gate("_resolve_epss_threshold"), "0.5"),
    "GATE_REACHABLE_CRITICAL_ONLY": (_gate("_resolve_reachable_critical_only"), "true"),
    "GATE_EPSS_ON_MISSING_DATA": (_gate("_resolve_epss_on_missing_data"), "block"),
    "GATE_KEV_ENABLED": (_gate("_resolve_axis_enabled", "GATE_KEV_ENABLED"), "true"),
    "GATE_KEV_ON_MISSING_DATA": (
        _gate("_resolve_axis_on_missing_data", "GATE_KEV_ON_MISSING_DATA"),
        "block",
    ),
    "GATE_EOL_ENABLED": (_gate("_resolve_axis_enabled", "GATE_EOL_ENABLED"), "true"),
    "GATE_EOL_ON_MISSING_DATA": (
        _gate("_resolve_axis_on_missing_data", "GATE_EOL_ON_MISSING_DATA"),
        "block",
    ),
    "GATE_INCOMPLETE_SCAN_ENABLED": (
        _gate("_resolve_axis_enabled", "GATE_INCOMPLETE_SCAN_ENABLED"),
        "true",
    ),
    "GATE_INCOMPLETE_SCAN_ON_UNKNOWN": (
        _gate("_resolve_axis_on_missing_data", "GATE_INCOMPLETE_SCAN_ON_UNKNOWN"),
        "block",
    ),
    "GITHUB_TOKEN": (_comment_token("github"), "ghp_token"),
    "TRUSTEDOSS_GITHUB_TOKEN": (_comment_token("github"), "ghp_token"),
    "GITLAB_TOKEN": (_comment_token("gitlab"), "glpat_token"),
    "TRUSTEDOSS_GITLAB_TOKEN": (_comment_token("gitlab"), "glpat_token"),
    "GITLAB_API_BASE": (_gitlab_api_base, "https://gitlab.example/api/v4"),
    "GITLAB_HOST_ALIASES": (_gitlab_host_aliases, "gitlab.example"),
    "PR_COMMENT_REPOSITORIES": (_comment_repositories, "github:acme/app=*"),
    "PORTAL_PUBLIC_URL": (_portal_url, "https://portal.example"),
    "CONTAINER_SCAN_ALLOWED_REGISTRIES": (_registries, "registry.example"),
    "OSORI_SNAPSHOT_PATH": (_osori_path, "/data/osori.json"),
    "SBOM_AUTHOR": (_config("sbom_author"), "Example Co."),
    # The name before 0.27.0, read by renamed_env while the new one is empty.
    "TRUSCA_INSTANCE_ID": (_config("portal_instance_id"), "an-old-instance"),
    # Read through a constant name in core.crypto, so the tree walk misses it.
    "GITHUB_APP_ENCRYPTION_KEY": (_crypto_keys, "A" * 43 + "="),
    # Assembled at runtime (DYNAMIC_KEY_PREFIXES); empty falls back to the
    # gate default and then to VULN_SLA_DAYS_<SEVERITY>.
    **{
        f"SECURITY_FINDING_SLA_DAYS_{suffix}": (_sla_days(suffix), "11")
        for suffix in DYNAMIC_KEY_PREFIXES["SECURITY_FINDING_SLA_DAYS_"]
    },
}

# Anchor keys passed as `${KEY:-}` that the test above cannot check, and why.
# These are not read by the backend: integrations._subprocess_env forwards
# them verbatim to cdxgen and the package managers it runs, an empty value
# included, so whether "" means unset is up to each tool and is not visible
# from here. Listed so a new key cannot join them silently.
EMPTY_NOT_CHECKED: dict[str, str] = {
    "MVN_ARGS": "forwarded to cdxgen, which appends it to its mvn command",
    "NPM_CONFIG_USERCONFIG": "forwarded to npm as its user config path",
    "PIP_CONFIG_FILE": "forwarded to pip as its config file path",
}

# Anchor entries that are not the plain `${KEY:-default}` or `${KEY}` form, so
# the default comparison below does not see them. Pinned so that a new entry
# in another form fails here instead of being skipped.
UNPARSED_ANCHOR_ENTRIES: dict[str, str] = {
    "DATABASE_URL": "falls back to DATABASE_URL_APP, then itself",
    "DATABASE_URL_APP": "falls back to DATABASE_URL",
    "WORKSPACE_HOST_PATH": "fixed to the workspace mount, /workspace",
    "BACKUPS_ROOT": "fixed to the backups-data volume mount",
    "SECURITY_CHECK_STORAGE_PATH": "fixed to the security-checks-data volume mount",
}

# `:-` (the default when unset or empty) and `-` (when unset only: an empty
# value reaches the container, for a switch whose empty value means off).
_COMPOSE_DEFAULT = re.compile(r"^\$\{(?P<key>[A-Z][A-Z0-9_]*)(?P<op>:?-)?(?P<default>[^${}]*)\}$")
_COMPUTED = "<computed>"


def _compose(path: Path) -> dict[str, Any]:
    document: dict[str, Any] = yaml.safe_load(path.read_text())
    return document


def _keys_passed_to_containers(path: Path) -> set[str]:
    return {
        key
        for service in (_compose(path).get("services") or {}).values()
        for key in ((service or {}).get("environment") or {})
    }


@functools.cache
def _code_defaults() -> dict[str, set[str | None]]:
    """For each key read by a direct call or a helper, the defaults it is read
    with: a literal as the string an env value would carry, None for no
    default, and ``_COMPUTED`` for an expression."""
    trees = _source_trees()
    helpers: set[str] = set()
    for tree in trees.values():
        helpers |= _helper_names(tree)
    defaults: dict[str, set[str | None]] = {}
    for tree in trees.values():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            callee = (
                node.func.attr
                if isinstance(node.func, ast.Attribute)
                else getattr(node.func, "id", "")
            )
            first = node.args[0]
            if not (_is_direct_env_read(node) or callee in helpers):
                continue
            if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
                continue
            given: ast.expr | None = node.args[1] if len(node.args) > 1 else None
            for keyword in node.keywords:
                if keyword.arg == "default":
                    given = keyword.value
            value: str | None
            if given is None:
                value = None
            elif isinstance(given, ast.Constant) and isinstance(given.value, bool):
                value = str(given.value).lower()
            elif isinstance(given, ast.Constant) and isinstance(given.value, str | int | float):
                value = str(given.value)
            else:
                value = _COMPUTED
            defaults.setdefault(first.value, set()).add(value)
    return defaults


def _literal_defaults(values: set[str | None]) -> set[str]:
    return {value for value in values if value is not None and value != _COMPUTED}


def _dockerfile_env_keys() -> set[str]:
    """Names set by an ``ENV`` instruction in a backend Dockerfile.

    ``ARG`` alone does not count: a build argument is gone at run time unless
    an ``ENV`` copies it. Continuation lines are joined first, because one
    ``ENV`` often sets several names.
    """
    names: set[str] = set()
    for path in BACKEND_ROOT.glob("Dockerfile*"):
        logical = re.sub(r"\\\n", " ", path.read_text())
        for line in logical.splitlines():
            match = re.match(r"^\s*ENV\s+(.*)$", line)
            if not match:
                continue
            body = match.group(1)
            if "=" in body.split()[0]:
                names |= set(re.findall(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=", body))
            else:
                names.add(body.split()[0])
    return names


def _anchor_defaults() -> dict[str, str | None]:
    """Anchor keys written `${KEY:-default}` or `${KEY-default}` (the default)
    or `${KEY}` (None), and the ones the backend service adds of its own.
    worker-scan's and worker-build's own keys are read with them."""
    services = _compose(COMPOSE_PROD)["services"]
    entries = {
        **services["worker-build"]["environment"],
        **services["worker-scan"]["environment"],
        **services["backend"]["environment"],
    }
    found: dict[str, str | None] = {}
    for key, raw in entries.items():
        match = _COMPOSE_DEFAULT.match(str(raw))
        if match and match.group("key") == key:
            found[key] = match.group("default") if match.group("op") else None
    return found


def test_every_template_key_is_passed_or_declared_not_passed() -> None:
    template = _keys_in_env_example()
    passed = _keys_passed_to_containers(COMPOSE_PROD)
    declared = set(NOT_PASSED_TO_CONTAINERS)
    unclassified = sorted(template - passed - declared)
    assert not unclassified, (
        ".env.example offers these keys but docker-compose.yml passes them to no "
        "container, so setting them changes nothing. Add them to the service "
        "environment (with the code's default after `:-`), or to "
        f"NOT_PASSED_TO_CONTAINERS with the reason: {unclassified}"
    )
    both = sorted(passed & declared)
    assert not both, f"declared not passed, but docker-compose.yml passes them: {both}"
    gone = sorted(declared - template)
    assert not gone, f"NOT_PASSED_TO_CONTAINERS lists keys .env.example no longer offers: {gone}"


# Settings the reference documents and docker-compose.yml passes to no
# container, besides NOT_PASSED_TO_CONTAINERS (which lists template keys).
DOCUMENTED_NOT_PASSED: dict[str, str] = {
    **dict.fromkeys(
        (
            "ADMIN_EMAIL",
            "ADMIN_PASSWORD",
            "CLEAN_ALREADY_ANONYMISED",
            "CONFIRM",
            "MODE",
            "SUBJECT_USER_ID",
        ),
        "given to one run of an administration script with `-e`",
    ),
    "BACKUP_DIR": "an argument of the host's backup script",
    "SCAN_ENGINE_BACKEND": "the chart sets it; compose runs engine steps through Docker",
    **dict.fromkeys(
        (
            "SCAN_ENGINE_K8S_FS_GROUP",
            "SCAN_ENGINE_K8S_IMAGE_PULL_SECRETS",
            "SCAN_ENGINE_K8S_NAMESPACE",
            "SCAN_ENGINE_K8S_NODE_SELECTOR",
            "SCAN_ENGINE_K8S_PRIORITY_CLASS",
            "SCAN_ENGINE_K8S_SECRET_NAME",
            "SCAN_ENGINE_K8S_SERVICE_ACCOUNT",
            "SCAN_ENGINE_K8S_TRIVY_CLAIM",
            "SCAN_ENGINE_K8S_WORKSPACE_CLAIM",
        ),
        "Kubernetes only",
    ),
    # The docker-compose V1 binary exports SSL_CERT_FILE for itself, so a
    # substitution would hand its own temporary path to the containers. The
    # private CA page sets these in docker-compose.override.yml.
    **dict.fromkeys(
        (
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "NODE_EXTRA_CA_CERTS",
            "REQUESTS_CA_BUNDLE",
            "GIT_SSL_CAINFO",
            "GIT_SSL_CAPATH",
        ),
        "set in docker-compose.override.yml, with explicit values",
    ),
    **dict.fromkeys(
        ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"),
        "set in docker-compose.override.yml or the Docker client's config",
    ),
}


def test_every_documented_setting_reaches_a_container_or_says_why_not() -> None:
    passed = _keys_passed_to_containers(COMPOSE_PROD)
    documented = _keys_in_reference()
    excepted = set(NOT_PASSED_TO_CONTAINERS) | set(DOCUMENTED_NOT_PASSED)
    unreachable = sorted(documented - passed - excepted)
    assert not unreachable, (
        "the reference documents these, but docker-compose.yml passes them to no "
        f"container, so writing them in .env does nothing: {unreachable}"
    )
    stale = sorted(key for key in DOCUMENTED_NOT_PASSED if key in passed or key not in documented)
    assert not stale, f"DOCUMENTED_NOT_PASSED entries passed or no longer documented: {stale}"


# Settings one service of the backend image gets and the backend does not.
_OWN_SETTINGS = {"worker-engine": {"DOCKER_HOST"}, "worker-scan": {"WORKER_BUILD_URL"}}
# Shared settings a service is given a value of its own for: how it runs, not
# what an operator wrote in .env for the whole installation.
_OWN_VALUES = {
    "TRIVY_DB_BOOTSTRAP_ON_START",
    "DB_SYNC_POOL_SIZE",
    "DB_SYNC_MAX_OVERFLOW",
    "CELERY_WORKER_REMOTE_CONTROL",
}


def test_a_setting_reaches_the_services_that_read_it() -> None:
    """Passed to some container is not enough: a key added to one worker alone
    satisfied the checks around this one while the backend ran the default."""
    document = _compose(COMPOSE_PROD)
    shared = document["x-backend-env"]
    read = _keys_read_by_backend()
    users = {
        name: environment
        for name, service in document["services"].items()
        if isinstance(environment := service.get("environment") or {}, dict)
        and set(environment) & set(shared) >= {"DATABASE_URL", "REDIS_URL"}
    }
    assert {"backend", "beat", "worker-scan", "worker-default", "worker-engine"} <= set(users)
    for name, environment in users.items():
        assert not set(shared) - set(environment), name
        own = {key for key in environment if key in read and key not in shared}
        if name != "backend":
            assert own == _OWN_SETTINGS.get(name, set()), name
        changed = {key for key in shared if environment[key] != shared[key]}
        assert changed <= _OWN_VALUES, f"{name}: {sorted(changed - _OWN_VALUES)}"


# Written `${KEY-default}` in docker-compose.yml: an empty value in .env is a
# choice (no extra path, no state, a switch left off) and reaches the code.
# Everything else is `${KEY:-default}`, where an empty value means the default.
EMPTY_IS_A_CHOICE = {
    "CHANGE_REQUESTS_ENABLED",
    "CHECK_POLICIES_WRITE_ENABLED",
    "DISK_GUARD_EXTRA_PATHS",
    "GATE_CHECKS_ENABLED",
    "SECURITY_FINDING_STATES_ENABLED",
    "VCS_CONNECTIONS_ENABLED",
}


def test_an_empty_value_means_the_default_except_where_it_is_a_choice() -> None:
    environment = _compose(COMPOSE_PROD)["services"]["backend"]["environment"]
    single_dash = {
        match.group("key")
        for raw in environment.values()
        if (match := _COMPOSE_DEFAULT.match(str(raw))) and match.group("op") == "-"
    }
    assert single_dash == EMPTY_IS_A_CHOICE


def _documented_defaults(page: Path) -> list[tuple[str, str]]:
    """Each key with the text of its row's second column."""
    rows = []
    for line in page.read_text().splitlines():
        if line.startswith("| `"):
            cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]]
            rows += [(key, cells[1]) for key in re.findall(r"`([A-Z][A-Z0-9_]*)`", cells[0])]
    return rows


# Rows whose default is not the code's, on purpose.
DOCUMENTED_DEFAULT_DIFFERS = {
    "BOMLENS_PORTAL_INSTANCE_ID": "read with the former name as the fallback; default after that",
    "CORS_ALLOWED_ORIGINS": "the wizard writes it; the code's default is for dev",
    "SCANCODE_ENABLED": "the row names both the compose and the code default",
    "TRIVY_CACHE_DIR": "docker-compose.yml passes the path of the cache volume",
    "WORKER_BUILD_URL": "docker-compose.yml names its service; the code has no default",
}


def _as_env_text(value: object) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _defaults_from_accessors() -> dict[str, set[str]]:
    """What each ``core.config`` accessor that names one key returns while the
    key is unset, for keys whose default is not a literal at the read."""
    from core import config

    tree = _source_trees()[BACKEND_ROOT / "core" / "config.py"]
    found: dict[str, set[str]] = {}
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef) or fn.args.args or fn.args.kwonlyargs:
            continue
        keys = {
            node.args[0].value
            for node in ast.walk(fn)
            if isinstance(node, ast.Call)
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and KEY_PATTERN.match(str(node.args[0].value))
        }
        if len(keys) != 1:
            continue
        try:
            value = getattr(config, fn.name)()
        except Exception:  # noqa: BLE001, S112 - a required key has no default
            continue
        texts = {_as_env_text(value)}
        if isinstance(value, list | tuple):
            parts = [_as_env_text(part) for part in value]
            texts |= {",".join(parts), " ".join(parts)}
        found.setdefault(keys.pop(), set()).update(texts)
    return found


def _module_default(module: str, function: str, *args: str) -> Callable[[], str]:
    def read() -> str:
        return _as_env_text(getattr(importlib.import_module(module), function)(*args))

    return read


# Defaults neither of the two readings above finds: read outside core.config
# with a constant for the default.
DEFAULTS_READ_ELSEWHERE: dict[str, Callable[[], str]] = {
    **{
        key: _module_default("services.policy_gate", "_resolve_axis_on_missing_data", key)
        for key in (
            "GATE_EOL_ON_MISSING_DATA",
            "GATE_INCOMPLETE_SCAN_ON_UNKNOWN",
            "GATE_KEV_ON_MISSING_DATA",
        )
    },
    "GATE_EPSS_ON_MISSING_DATA": _module_default(
        "services.policy_gate", "_resolve_epss_on_missing_data"
    ),
    "GITLAB_API_BASE": _module_default("services.sca_comment", "gitlab_api_base"),
    "MALICIOUS_WAIVE_MAX_DAYS": _module_default(
        "services.license_policy_service", "_max_malicious_waive_days"
    ),
    "TRIVY_DB_REFRESH_HOURS": _module_default(
        "integrations.trivy", "trivy_db_refresh_interval_hours"
    ),
    "VEX_IMPORT_MAX_BYTES": _module_default("services.vex_import", "_max_document_bytes"),
}


def test_the_reference_shows_the_code_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """TRIVY_TIMEOUT_SECONDS was documented as 300 while the code ran 1800, and
    a file that repeated the documented value changed the behaviour once the
    key was passed."""
    for key in _keys_read_by_backend():
        if key not in {"SECRET_KEY", "API_KEY_HMAC_SECRET", "DATABASE_URL"}:
            monkeypatch.delenv(key, raising=False)
    literal, computed = _code_defaults(), _defaults_from_accessors()
    wrong: list[str] = []
    unfound: set[str] = set()
    read_elsewhere: set[str] = set()
    checked = 0
    for page in (ENV_REFERENCE, ENV_REFERENCE_KO):
        for key, cell in _documented_defaults(page):
            if key in DOCUMENTED_DEFAULT_DIFFERS or key not in literal:
                continue
            shown = re.match(r"`([^`]*)`", cell)
            in_code = _literal_defaults(literal[key]) - {""}
            if not in_code and shown:
                in_code = computed.get(key, set())
                if key in DEFAULTS_READ_ELSEWHERE:
                    in_code = {DEFAULTS_READ_ELSEWHERE[key]()}
                    read_elsewhere.add(key)
                if not in_code:
                    unfound.add(key)
                    continue
            if in_code:
                checked += 1
                if shown is None or shown.group(1) not in in_code:
                    wrong.append(f"{page.parts[-6]} {key}: {cell[:60]!r}, code {sorted(in_code)}")
    assert checked > 300
    assert not wrong, "\n".join(wrong)
    assert not unfound, f"add these to DEFAULTS_READ_ELSEWHERE: {sorted(unfound)}"
    assert read_elsewhere == set(DEFAULTS_READ_ELSEWHERE)


def test_every_key_the_backend_reads_reaches_a_container_or_says_why_not() -> None:
    excepted = (
        set(NOT_PASSED_TO_CONTAINERS)
        | set(DOCUMENTED_NOT_PASSED)
        | DEVELOPMENT_ONLY
        | PLATFORM_KEYS
    )
    lost = set(_keys_read_by_backend()) - _keys_passed_to_containers(COMPOSE_PROD) - excepted
    assert not lost, sorted(lost)


def test_development_only_keys_do_nothing_outside_dev(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.config import scan_load_test_delay_seconds

    monkeypatch.setenv("SCAN_LOAD_TEST_DELAY_ENABLED", "true")
    monkeypatch.setenv("SCAN_LOAD_TEST_DELAY_SECONDS", "9")
    monkeypatch.setenv("APP_ENV", "dev")
    assert scan_load_test_delay_seconds() == 9
    monkeypatch.setenv("APP_ENV", "prod")
    assert scan_load_test_delay_seconds() == 0


def test_the_two_languages_document_the_same_keys() -> None:
    english, korean = _keys_in_reference(), _keys_in_reference(ENV_REFERENCE_KO)
    assert (
        english == korean
    ), f"only in English: {sorted(english - korean)}, only in Korean: {sorted(korean - english)}"


# Where a setting the backend service alone gets may be read: code that runs
# while a request is answered. A reader in tasks/ would see the default.
_REQUEST_CODE = ("api/", "core/", "main.py", "integrations/oauth/", "scripts/")
_REQUEST_SERVICES = {
    "services/admin_user_service.py",
    "services/oauth_service.py",
    "services/password_reset_service.py",
}


def test_settings_only_the_backend_gets_are_read_only_there() -> None:
    document = _compose(COMPOSE_PROD)
    own = set(document["services"]["backend"]["environment"]) - set(document["x-backend-env"])
    assert {"DOMAIN", "PASSWORD_RESET_BASE_URL", "WEBHOOK_RATE_LIMIT"} <= own
    config_tree = _source_trees()[BACKEND_ROOT / "core" / "config.py"]
    functions = [n for n in ast.walk(config_tree) if isinstance(n, ast.FunctionDef)]
    readers = {
        fn.name
        for fn in functions
        for node in ast.walk(fn)
        if isinstance(node, ast.Constant) and node.value in own
    }
    # Accessors that call one of those accessors read the setting as well.
    for _ in range(3):
        readers |= {
            fn.name
            for fn in functions
            for node in ast.walk(fn)
            if isinstance(node, ast.Call) and _callee(node) in readers
        }
    assert {"password_reset_base_url", "webhook_rate_limit"} <= readers
    elsewhere = sorted(
        f"{where}: {node.id}"
        for path, tree in _source_trees().items()
        if not (where := path.relative_to(BACKEND_ROOT).as_posix()).startswith(_REQUEST_CODE)
        and where not in _REQUEST_SERVICES
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and node.id in readers
    )
    assert not elsewhere, f"move the setting to x-backend-env, a worker reads it: {elsewhere}"


# ---------------------------------------------------------------------------
# The Helm chart
# ---------------------------------------------------------------------------


def _chart_env_keys() -> set[str]:
    """Names the chart's shared ConfigMap gives every backend container."""
    text = (CHART / "templates" / "configmap-env.yaml").read_text()
    return set(re.findall(r"^  ([A-Z][A-Z0-9_]*):", text, re.M))


def test_the_chart_sets_only_keys_something_reads() -> None:
    chart = _chart_env_keys()
    assert {"APP_ENV", "TRIVY_TIMEOUT_SECONDS", "DOMAIN"} <= chart
    # AUTO_MIGRATE is read by docker-entrypoint.sh.
    unread = chart - set(_keys_read_by_backend()) - _keys_forwarded_to_subprocesses()
    assert unread <= {"AUTO_MIGRATE"}, sorted(unread)


def test_every_chart_workload_with_the_settings_takes_the_extra_ones() -> None:
    """`env.extraEnv` is how a Helm install sets a documented key the chart has
    no value for, so each pod that gets the shared settings has to take it."""
    users = {
        path.name: path.read_text()
        for path in (CHART / "templates").glob("*.yaml")
        if '"trustedoss.fullname" . }}-env' in path.read_text()
        and path.name != "configmap-env.yaml"
    }
    assert {"deployment-backend.yaml", "deployment-worker-default.yaml"} <= set(users)
    missing = sorted(
        name
        for name, text in users.items()
        if 'include "trustedoss.extraEnv"' not in text
        or 'include "trustedoss.extraEnvFrom"' not in text
    )
    assert not missing, missing


def test_the_chart_keeps_the_code_default_of_the_trivy_limit() -> None:
    """Under a key of its own, with the default in the template as well.

    Charts before 0.31.1 had `timeoutSeconds: 300`, which nothing read. Values
    kept from one (`--reuse-values`, or a file that repeats it) would cut
    matching from 30 minutes to 5, and hold no value for the new key.
    """
    trivy = yaml.safe_load((CHART / "values.yaml").read_text())["env"]["trivy"]
    default = str(trivy["sbomTimeoutSeconds"])
    assert _code_defaults()["TRIVY_TIMEOUT_SECONDS"] == {default}
    assert "timeoutSeconds" not in trivy
    templates = "\n".join(p.read_text() for p in (CHART / "templates").iterdir())
    assert ".trivy.timeoutSeconds" not in templates
    assert (
        f"TRIVY_TIMEOUT_SECONDS: {{{{ .Values.env.trivy.sbomTimeoutSeconds | default {default} |"
        in templates
    )


def _reason_problems(key: str, reason: str) -> list[str]:
    read = _keys_read_by_backend()
    host_scripts = "\n".join(p.read_text() for p in (REPO_ROOT / "scripts").glob("*.sh"))
    problems: list[str] = []
    if reason not in _NOT_PASSED_REASONS:
        problems.append(f"{key}: unknown reason {reason!r}")
    elif reason == "compose":
        if "${" + key not in COMPOSE_PROD.read_text():
            problems.append(f"{key}: docker-compose.yml does not substitute it")
        if key in read:
            problems.append(f"{key}: the backend reads it, so compose must pass it")
    elif reason == "image":
        if key not in _dockerfile_env_keys():
            problems.append(f"{key}: no Dockerfile ENV sets it")
    elif reason == "host":
        if key not in host_scripts:
            problems.append(f"{key}: no host script reads it")
        if key in read:
            problems.append(f"{key}: the backend reads it, so compose must pass it")
    elif reason == "dsn-part":
        if key not in read or "DATABASE_URL" not in _keys_passed_to_containers(COMPOSE_PROD):
            problems.append(f"{key}: not a DSN part the code reads beside DATABASE_URL")
    elif reason == "owner-dsn":
        # The code reads it (core.config, for migrations), and a host script
        # takes it from .env to hand to the one-off migration container.
        if key not in read or f'"^{key}=' not in host_scripts:
            problems.append(f"{key}: not the owner DSN a host script hands to a migration")
    elif reason == "dev-only" and key not in _keys_passed_to_containers(COMPOSE_DEV):
        problems.append(f"{key}: docker-compose.dev.yml does not pass it either")
    return problems


def test_each_reason_for_not_passing_still_holds() -> None:
    problems = [
        problem
        for key, reason in sorted(NOT_PASSED_TO_CONTAINERS.items())
        for problem in _reason_problems(key, reason)
    ]
    assert not problems, problems


@pytest.mark.parametrize(
    ("key", "reason", "expected"),
    [
        ("SUBJECT_USER_ID", "compose", "does not substitute it"),
        ("STALE_QUEUED_SCAN_GRACE_SECONDS", "compose", "the backend reads it"),
        ("GATE_KEV_ENABLED", "image", "no Dockerfile ENV sets it"),
        ("APT_SECURITY_REFRESH", "image", "no Dockerfile ENV sets it"),
        ("LOGIN_THROTTLE_FAILURES", "host", "no host script reads it"),
        ("IMAGE_TAG", "dsn-part", "not a DSN part"),
        ("IMAGE_TAG", "owner-dsn", "not the owner DSN"),
        ("GATE_KEV_ENABLED", "dev-only", "does not pass it either"),
        ("IMAGE_TAG", "forgotten", "unknown reason"),
    ],
)
def test_a_wrong_reason_is_caught(key: str, reason: str, expected: str) -> None:
    """Each reason check rejects a key it does not describe, for the reason it
    exists to check, so a reason that no longer holds cannot pass."""
    problems = _reason_problems(key, reason)
    assert any(expected in problem for problem in problems), problems


def test_dockerfile_env_reading_ignores_build_args() -> None:
    names = _dockerfile_env_keys()
    # Set by `ENV` on the continuation line of a two-name instruction.
    assert "TYPECODE_LIBMAGIC_PATH" in names
    assert "TRUSTEDOSS_VERSION" in names
    # Declared with `ARG` only, so not present at run time.
    assert "APT_SECURITY_REFRESH" not in names


def test_every_anchor_entry_the_default_check_skips_is_pinned() -> None:
    anchor = set(_compose(COMPOSE_PROD)["services"]["backend"]["environment"])
    skipped = anchor - set(_anchor_defaults())
    assert skipped == set(UNPARSED_ANCHOR_ENTRIES), (
        f"not compared with the code's default: {sorted(skipped - set(UNPARSED_ANCHOR_ENTRIES))}; "
        f"pinned but now parsed or gone: {sorted(set(UNPARSED_ANCHOR_ENTRIES) - skipped)}"
    )


def test_compose_defaults_are_the_code_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """`${KEY:-x}` is what the container gets when .env leaves KEY out, and the
    code's own default never applies once the variable exists."""
    for key in COMPOSE_DEFAULTS_FROM_CODE:
        monkeypatch.delenv(key, raising=False)
    code = _code_defaults()
    mismatched: list[str] = []
    for key, given in sorted(_anchor_defaults().items()):
        if key in DELIBERATE_COMPOSE_DEFAULTS:
            continue
        if key in COMPOSE_DEFAULTS_FROM_CODE:
            expected = COMPOSE_DEFAULTS_FROM_CODE[key]()
            if given != expected:
                mismatched.append(f"{key}: compose {given!r}, code {expected!r}")
            continue
        literals = _literal_defaults(code.get(key, set()))
        if literals and literals != {given}:
            mismatched.append(f"{key}: compose {given!r}, code {sorted(literals)}")
    assert not mismatched, (
        "these anchor defaults differ from the code's, so an operator who leaves "
        "the key out of .env gets something other than the documented default. "
        f"Use the code's default, or record why in DELIBERATE_COMPOSE_DEFAULTS: {mismatched}"
    )


def test_the_default_comparison_sees_known_defaults() -> None:
    """Without this, an extraction that found nothing would pass the test above."""
    code = _code_defaults()
    assert code["STALE_QUEUED_SCAN_GRACE_SECONDS"] == {"900"}
    assert code["LOGIN_THROTTLE_FAILURES"] == {"10"}
    assert code["GROUP_CASCADE_ENABLED"] == {"true"}
    assert code["GATE_KEV_ENABLED"] == {None}
    anchor = _anchor_defaults()
    assert anchor["STALE_QUEUED_SCAN_GRACE_SECONDS"] == "900"
    assert anchor["GATE_KEV_ENABLED"] == ""
    assert anchor["CORS_ALLOWED_ORIGINS"] is None


def test_deliberate_defaults_still_differ() -> None:
    """An exemption whose difference is gone would hide the next one."""
    code = _code_defaults()
    anchor = _anchor_defaults()
    stale = sorted(
        key
        for key in DELIBERATE_COMPOSE_DEFAULTS
        if key not in anchor or _literal_defaults(code.get(key, set())) == {anchor[key]}
    )
    assert not stale, f"no longer differ from the code, drop the exemption: {stale}"


def test_every_empty_default_without_a_code_default_is_accounted_for() -> None:
    """Set equality between the anchor keys that hand the process an empty
    string where the code has no default of its own (or the tree walk does not
    see the read), and the keys checked below plus the ones listed as not
    checkable."""
    code = _code_defaults()
    needing = {
        key
        for key, given in _anchor_defaults().items()
        if given == ""
        and not _literal_defaults(code.get(key, set()))
        and key not in DELIBERATE_COMPOSE_DEFAULTS
    }
    checked, listed = set(EMPTY_READS_AS_UNSET), set(EMPTY_NOT_CHECKED)
    assert not checked & listed, sorted(checked & listed)
    assert checked | listed == needing, (
        f"neither checked nor listed: {sorted(needing - checked - listed)}, "
        f"no longer passed empty: {sorted((checked | listed) - needing)}"
    )


@pytest.mark.parametrize("key", sorted(EMPTY_NOT_CHECKED))
def test_the_unchecked_empty_keys_are_only_forwarded(
    key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reason EMPTY_NOT_CHECKED gives holds only while the backend does not
    read the key and cdxgen's environment receives it as given, empty too."""
    from integrations import _subprocess_env

    assert key not in _keys_read_by_backend(), f"{key} is read by the backend now"
    monkeypatch.setenv(key, "")
    assert _subprocess_env.scrubbed_env_for_cdxgen().get(key) == ""


def _outcome(read: Callable[[], Any]) -> tuple[str, Any]:
    try:
        return ("value", read())
    except Exception as exc:  # noqa: BLE001 - the outcome is what is compared
        return ("raises", (type(exc).__name__, str(exc)))


@pytest.mark.parametrize("key", sorted(EMPTY_READS_AS_UNSET))
def test_an_empty_value_reads_as_unset(key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "dev")
    monkeypatch.setenv("SECRET_KEY", "k" * 64)
    for other in EMPTY_READS_AS_UNSET:
        monkeypatch.delenv(other, raising=False)
    read, reacts_to = EMPTY_READS_AS_UNSET[key]
    unset = _outcome(read)
    monkeypatch.setenv(key, "")
    empty = _outcome(read)
    assert empty == unset, f"{key}: unset gives {unset}, empty gives {empty}"
    # The comparison means nothing unless this accessor reads this key.
    monkeypatch.setenv(key, reacts_to)
    assert _outcome(read) != unset, f"{key}: the accessor does not react to the key"
